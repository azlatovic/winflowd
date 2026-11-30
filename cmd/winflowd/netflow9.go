package main

import (
	"encoding/binary"
	"net"
	"time"
)

// NetFlow v9 (RFC 3954) exporter.

const (
	tmplIDv4 = 256
	tmplIDv6 = 257
)

// NetFlow v9 field type IDs.
const (
	fInBytes        = 1
	fInPkts         = 2
	fProtocol       = 4
	fSrcTos         = 5
	fTCPFlags       = 6
	fL4SrcPort      = 7
	fIPv4SrcAddr    = 8
	fInputSNMP      = 10
	fL4DstPort      = 11
	fIPv4DstAddr    = 12
	fOutputSNMP     = 14
	fLastSwitched   = 21
	fFirstSwitched  = 22
	fIPv6SrcAddr    = 27
	fIPv6DstAddr    = 28
	fIPProtoVersion = 60
	fDirection      = 61
	fObsDomainID    = 149 // observationDomainId: the Source ID, repeated in every record
)

type field struct{ typ, length uint16 }

func templateFields(v6 bool) []field {
	src, dst, alen := uint16(fIPv4SrcAddr), uint16(fIPv4DstAddr), uint16(4)
	if v6 {
		src, dst, alen = fIPv6SrcAddr, fIPv6DstAddr, 16
	}
	return []field{
		{src, alen},
		{dst, alen},
		{fL4SrcPort, 2},
		{fL4DstPort, 2},
		{fProtocol, 1},
		{fSrcTos, 1},
		{fTCPFlags, 1},
		{fDirection, 1},
		{fIPProtoVersion, 1},
		{fInBytes, 8},
		{fInPkts, 8},
		{fFirstSwitched, 4},
		{fLastSwitched, 4},
		{fInputSNMP, 4},
		{fOutputSNMP, 4},
		{fObsDomainID, 4},
	}
}

func recordLen(v6 bool) int {
	n := 0
	for _, f := range templateFields(v6) {
		n += int(f.length)
	}
	return n
}

// Exporter encodes flows as NetFlow v9 and sends them over UDP.
type Exporter struct {
	conn         net.Conn
	SourceID     uint32
	Boot         time.Time // reference for sysUptime / FIRST/LAST_SWITCHED
	IfIndex      uint32
	MaxSize      int           // max UDP payload
	TmplPackets  int           // resend templates every N export packets
	TmplInterval time.Duration // ...or at least this often

	seq           uint32
	pktsSinceTmpl int
	lastTmpl      time.Time
	sentTmpl      bool

	PacketsSent uint64
	FlowsSent   uint64
	SendErrors  uint64
}

func NewExporter(conn net.Conn) *Exporter {
	return &Exporter{conn: conn, MaxSize: 1400, TmplPackets: 20, TmplInterval: time.Minute, IfIndex: 1}
}

func (e *Exporter) uptime(t time.Time) uint32 {
	d := t.Sub(e.Boot)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Millisecond)
}

type packetBuilder struct {
	buf      []byte
	count    uint16 // records (template + data) in this packet
	fsStart  int    // offset of open data flowset, -1 if none
	fsTmplID uint16
}

func (e *Exporter) templatesDue(now time.Time) bool {
	return !e.sentTmpl || e.pktsSinceTmpl >= e.TmplPackets || now.Sub(e.lastTmpl) >= e.TmplInterval
}

func (e *Exporter) newPacket(now time.Time) *packetBuilder {
	pb := &packetBuilder{buf: make([]byte, 20, e.MaxSize), fsStart: -1}
	if e.templatesDue(now) {
		pb.appendTemplates()
		e.sentTmpl = true
		e.pktsSinceTmpl = 0
		e.lastTmpl = now
	}
	return pb
}

func (pb *packetBuilder) appendTemplates() {
	start := len(pb.buf)
	pb.buf = binary.BigEndian.AppendUint16(pb.buf, 0) // template flowset ID
	pb.buf = binary.BigEndian.AppendUint16(pb.buf, 0) // length, patched below
	for _, v6 := range []bool{false, true} {
		id := uint16(tmplIDv4)
		if v6 {
			id = tmplIDv6
		}
		fs := templateFields(v6)
		pb.buf = binary.BigEndian.AppendUint16(pb.buf, id)
		pb.buf = binary.BigEndian.AppendUint16(pb.buf, uint16(len(fs)))
		for _, f := range fs {
			pb.buf = binary.BigEndian.AppendUint16(pb.buf, f.typ)
			pb.buf = binary.BigEndian.AppendUint16(pb.buf, f.length)
		}
		pb.count++
	}
	binary.BigEndian.PutUint16(pb.buf[start+2:], uint16(len(pb.buf)-start))
}

func (pb *packetBuilder) closeFlowset() {
	if pb.fsStart < 0 {
		return
	}
	for (len(pb.buf)-pb.fsStart)%4 != 0 {
		pb.buf = append(pb.buf, 0)
	}
	binary.BigEndian.PutUint16(pb.buf[pb.fsStart+2:], uint16(len(pb.buf)-pb.fsStart))
	pb.fsStart = -1
}

// room reports whether one more record of the given template fits.
func (pb *packetBuilder) room(max int, tmplID uint16, rlen int) bool {
	need := rlen + 3 // worst-case padding
	if pb.fsStart < 0 || pb.fsTmplID != tmplID {
		need += 4 + 3 // new flowset header (+ padding of the previous one)
	}
	return len(pb.buf)+need <= max
}

// Export sends the given flows, splitting them over as many packets as needed.
func (e *Exporter) Export(flows []*Flow, now time.Time) error {
	if len(flows) == 0 {
		return nil
	}
	var lastErr error
	pb := e.newPacket(now)
	for _, f := range flows {
		v6 := f.Key.Src.Is6()
		id := uint16(tmplIDv4)
		if v6 {
			id = tmplIDv6
		}
		rlen := recordLen(v6)
		if !pb.room(e.MaxSize, id, rlen) {
			if err := e.send(pb, now); err != nil {
				lastErr = err
			}
			pb = e.newPacket(now)
		}
		if pb.fsStart < 0 || pb.fsTmplID != id {
			pb.closeFlowset()
			pb.fsStart = len(pb.buf)
			pb.fsTmplID = id
			pb.buf = binary.BigEndian.AppendUint16(pb.buf, id)
			pb.buf = binary.BigEndian.AppendUint16(pb.buf, 0)
		}
		pb.buf = e.appendRecord(pb.buf, f)
		pb.count++
		e.FlowsSent++
	}
	if err := e.send(pb, now); err != nil {
		lastErr = err
	}
	return lastErr
}

func (e *Exporter) appendRecord(b []byte, f *Flow) []byte {
	b = append(b, f.Key.Src.AsSlice()...)
	b = append(b, f.Key.Dst.AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, f.Key.SrcPort)
	b = binary.BigEndian.AppendUint16(b, f.Key.DstPort)
	ver := byte(4)
	if f.Key.Src.Is6() {
		ver = 6
	}
	b = append(b, f.Key.Proto, f.Tos, f.TCPFlags, f.Direction, ver)
	b = binary.BigEndian.AppendUint64(b, f.Bytes)
	b = binary.BigEndian.AppendUint64(b, f.Packets)
	b = binary.BigEndian.AppendUint32(b, e.uptime(f.First))
	b = binary.BigEndian.AppendUint32(b, e.uptime(f.Last))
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
	b = binary.BigEndian.AppendUint32(b, e.SourceID)
	return b
}

func (e *Exporter) send(pb *packetBuilder, now time.Time) error {
	pb.closeFlowset()
	h := pb.buf[:20]
	binary.BigEndian.PutUint16(h[0:], 9)
	binary.BigEndian.PutUint16(h[2:], pb.count)
	binary.BigEndian.PutUint32(h[4:], e.uptime(now))
	binary.BigEndian.PutUint32(h[8:], uint32(now.Unix()))
	binary.BigEndian.PutUint32(h[12:], e.seq)
	binary.BigEndian.PutUint32(h[16:], e.SourceID)
	e.seq++
	e.pktsSinceTmpl++
	_, err := e.conn.Write(pb.buf)
	if err != nil {
		e.SendErrors++
		return err
	}
	e.PacketsSent++
	return nil
}
