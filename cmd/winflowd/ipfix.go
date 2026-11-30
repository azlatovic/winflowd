package main

import (
	"encoding/binary"
	"net"
	"time"
)

// IPFIX (RFC 7011) exporter over UDP. Only standard IANA information
// elements are used, so collectors need no extra field definitions.

const (
	ipfixVersion      = 10
	ipfixTemplateSet  = 2
	ipfixHeaderLen    = 16
	ipfixTmplIDv4     = 256
	ipfixTmplIDv6     = 257
	ieOctetDelta      = 1   // octetDeltaCount
	iePacketDelta     = 2   // packetDeltaCount
	ieProtocol        = 4   // protocolIdentifier
	ieClassOfService  = 5   // ipClassOfService
	ieTCPControlBits  = 6   // tcpControlBits (unsigned16, RFC 7125)
	ieSrcPort         = 7   // sourceTransportPort
	ieSrcIPv4         = 8   // sourceIPv4Address
	ieIngressIf       = 10  // ingressInterface
	ieDstPort         = 11  // destinationTransportPort
	ieDstIPv4         = 12  // destinationIPv4Address
	ieEgressIf        = 14  // egressInterface
	ieSrcIPv6         = 27  // sourceIPv6Address
	ieDstIPv6         = 28  // destinationIPv6Address
	ieIPVersion       = 60  // ipVersion
	ieFlowDirection   = 61  // flowDirection (0 ingress, 1 egress)
	ieObsDomainID     = 149 // observationDomainId
	ieFlowStartMillis = 152 // flowStartMilliseconds (dateTimeMilliseconds)
	ieFlowEndMillis   = 153 // flowEndMilliseconds
)

func ipfixTemplateFields(v6 bool) []field {
	src, dst, alen := uint16(ieSrcIPv4), uint16(ieDstIPv4), uint16(4)
	if v6 {
		src, dst, alen = ieSrcIPv6, ieDstIPv6, 16
	}
	return []field{
		{src, alen},
		{dst, alen},
		{ieSrcPort, 2},
		{ieDstPort, 2},
		{ieProtocol, 1},
		{ieClassOfService, 1},
		{ieTCPControlBits, 2},
		{ieFlowDirection, 1},
		{ieIPVersion, 1},
		{ieOctetDelta, 8},
		{iePacketDelta, 8},
		{ieFlowStartMillis, 8},
		{ieFlowEndMillis, 8},
		{ieIngressIf, 4},
		{ieEgressIf, 4},
		{ieObsDomainID, 4},
	}
}

func ipfixRecordLen(v6 bool) int {
	n := 0
	for _, f := range ipfixTemplateFields(v6) {
		n += int(f.length)
	}
	return n
}

// IPFIXExporter encodes flows as IPFIX messages.
type IPFIXExporter struct {
	conn         net.Conn
	DomainID     uint32 // Observation Domain ID (header and every record)
	IfIndex      uint32 // fallback interface index
	MaxSize      int
	TmplPackets  int
	TmplInterval time.Duration

	seq           uint32 // data records sent before the current message (RFC 7011 3.1)
	pktsSinceTmpl int
	lastTmpl      time.Time
	sentTmpl      bool

	FlowsSent, PacketsSent, SendErrors uint64
}

func NewIPFIXExporter(conn net.Conn) *IPFIXExporter {
	return &IPFIXExporter{conn: conn, MaxSize: 1400, TmplPackets: 20, TmplInterval: time.Minute, IfIndex: 1}
}

func (e *IPFIXExporter) SetBoot(time.Time) {} // IPFIX uses absolute timestamps
func (e *IPFIXExporter) Counters() (uint64, uint64, uint64) {
	return e.FlowsSent, e.PacketsSent, e.SendErrors
}

type ipfixMsg struct {
	buf      []byte
	records  uint32 // data records in this message
	setStart int    // offset of the open data set, -1 if none
	setID    uint16
}

func (e *IPFIXExporter) newMsg(now time.Time) *ipfixMsg {
	m := &ipfixMsg{buf: make([]byte, ipfixHeaderLen, e.MaxSize), setStart: -1}
	if !e.sentTmpl || e.pktsSinceTmpl >= e.TmplPackets || now.Sub(e.lastTmpl) >= e.TmplInterval {
		start := len(m.buf)
		m.buf = binary.BigEndian.AppendUint16(m.buf, ipfixTemplateSet)
		m.buf = binary.BigEndian.AppendUint16(m.buf, 0)
		for _, v6 := range []bool{false, true} {
			id := uint16(ipfixTmplIDv4)
			if v6 {
				id = ipfixTmplIDv6
			}
			fs := ipfixTemplateFields(v6)
			m.buf = binary.BigEndian.AppendUint16(m.buf, id)
			m.buf = binary.BigEndian.AppendUint16(m.buf, uint16(len(fs)))
			for _, f := range fs {
				m.buf = binary.BigEndian.AppendUint16(m.buf, f.typ)
				m.buf = binary.BigEndian.AppendUint16(m.buf, f.length)
			}
		}
		binary.BigEndian.PutUint16(m.buf[start+2:], uint16(len(m.buf)-start))
		e.sentTmpl, e.pktsSinceTmpl, e.lastTmpl = true, 0, now
	}
	return m
}

// Sets carry no padding: IPFIX allows it, but records are fixed-length so
// the set length alone delimits them.
func (m *ipfixMsg) closeSet() {
	if m.setStart >= 0 {
		binary.BigEndian.PutUint16(m.buf[m.setStart+2:], uint16(len(m.buf)-m.setStart))
		m.setStart = -1
	}
}

func (e *IPFIXExporter) Export(flows []*Flow, now time.Time) error {
	if len(flows) == 0 {
		return nil
	}
	var lastErr error
	m := e.newMsg(now)
	for _, f := range flows {
		v6 := f.Key.Src.Is6()
		id := uint16(ipfixTmplIDv4)
		if v6 {
			id = ipfixTmplIDv6
		}
		need := ipfixRecordLen(v6)
		if m.setStart < 0 || m.setID != id {
			need += 4
		}
		if len(m.buf)+need > e.MaxSize && m.records > 0 {
			if err := e.send(m, now); err != nil {
				lastErr = err
			}
			m = e.newMsg(now)
		}
		if m.setStart < 0 || m.setID != id {
			m.closeSet()
			m.setStart, m.setID = len(m.buf), id
			m.buf = binary.BigEndian.AppendUint16(m.buf, id)
			m.buf = binary.BigEndian.AppendUint16(m.buf, 0)
		}
		m.buf = e.appendRecord(m.buf, f)
		m.records++
		e.FlowsSent++
	}
	if err := e.send(m, now); err != nil {
		lastErr = err
	}
	return lastErr
}

func (e *IPFIXExporter) appendRecord(b []byte, f *Flow) []byte {
	b = append(b, f.Key.Src.AsSlice()...)
	b = append(b, f.Key.Dst.AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, f.Key.SrcPort)
	b = binary.BigEndian.AppendUint16(b, f.Key.DstPort)
	ver := byte(4)
	if f.Key.Src.Is6() {
		ver = 6
	}
	b = append(b, f.Key.Proto, f.Tos)
	b = binary.BigEndian.AppendUint16(b, uint16(f.TCPFlags))
	b = append(b, f.Direction, ver)
	b = binary.BigEndian.AppendUint64(b, f.Bytes)
	b = binary.BigEndian.AppendUint64(b, f.Packets)
	b = binary.BigEndian.AppendUint64(b, uint64(f.First.UnixMilli()))
	b = binary.BigEndian.AppendUint64(b, uint64(f.Last.UnixMilli()))
	idx := f.Key.IfIndex
	if idx == 0 {
		idx = e.IfIndex
	}
	in, out := idx, uint32(0)
	if f.Direction == 1 {
		in, out = 0, idx
	}
	b = binary.BigEndian.AppendUint32(b, in)
	b = binary.BigEndian.AppendUint32(b, out)
	b = binary.BigEndian.AppendUint32(b, e.DomainID)
	return b
}

func (e *IPFIXExporter) send(m *ipfixMsg, now time.Time) error {
	m.closeSet()
	h := m.buf[:ipfixHeaderLen]
	binary.BigEndian.PutUint16(h[0:], ipfixVersion)
	binary.BigEndian.PutUint16(h[2:], uint16(len(m.buf)))
	binary.BigEndian.PutUint32(h[4:], uint32(now.Unix()))
	binary.BigEndian.PutUint32(h[8:], e.seq)
	binary.BigEndian.PutUint32(h[12:], e.DomainID)
	e.seq += m.records
	e.pktsSinceTmpl++
	if _, err := e.conn.Write(m.buf); err != nil {
		e.SendErrors++
		return err
	}
	e.PacketsSent++
	return nil
}
