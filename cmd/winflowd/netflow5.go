package main

import (
	"encoding/binary"
	"math"
	"net"
	"time"
)

// FlowExporter is implemented by the NetFlow v9 and v5 encoders.
type FlowExporter interface {
	Export(flows []*Flow, now time.Time) error
	SetBoot(t time.Time)
	Counters() (flows, packets, errors uint64)
}

func (e *Exporter) SetBoot(t time.Time) { e.Boot = t }
func (e *Exporter) Counters() (uint64, uint64, uint64) {
	return e.FlowsSent, e.PacketsSent, e.SendErrors
}

// V5Exporter encodes IPv4 flows as NetFlow v5 (fixed 48-byte records,
// at most 30 per packet). IPv6 flows cannot be represented and are dropped.
type V5Exporter struct {
	conn     net.Conn
	Boot     time.Time
	EngineID uint8
	IfIndex  uint16
	MaxSize  int

	flowSeq uint32 // total flows sent before the current packet

	FlowsSent, PacketsSent, SendErrors, Skipped uint64
}

const (
	v5HeaderLen = 24
	v5RecordLen = 48
	v5MaxRecs   = 30
)

func NewV5Exporter(conn net.Conn) *V5Exporter {
	return &V5Exporter{conn: conn, IfIndex: 1, MaxSize: 1400}
}

func (e *V5Exporter) SetBoot(t time.Time) { e.Boot = t }
func (e *V5Exporter) Counters() (uint64, uint64, uint64) {
	return e.FlowsSent, e.PacketsSent, e.SendErrors
}

func (e *V5Exporter) uptime(t time.Time) uint32 {
	d := t.Sub(e.Boot)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Millisecond)
}

func clamp32(v uint64) uint32 {
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

func (e *V5Exporter) Export(flows []*Flow, now time.Time) error {
	perPkt := (e.MaxSize - v5HeaderLen) / v5RecordLen
	if perPkt > v5MaxRecs {
		perPkt = v5MaxRecs
	}
	if perPkt < 1 {
		perPkt = 1
	}
	var lastErr error
	batch := make([]*Flow, 0, perPkt)
	flush := func() {
		if len(batch) > 0 {
			if err := e.send(batch, now); err != nil {
				lastErr = err
			}
			batch = batch[:0]
		}
	}
	for _, f := range flows {
		if !f.Key.Src.Is4() {
			e.Skipped++
			continue
		}
		batch = append(batch, f)
		if len(batch) == perPkt {
			flush()
		}
	}
	flush()
	return lastErr
}

func (e *V5Exporter) send(flows []*Flow, now time.Time) error {
	b := make([]byte, 0, v5HeaderLen+len(flows)*v5RecordLen)
	b = binary.BigEndian.AppendUint16(b, 5)
	b = binary.BigEndian.AppendUint16(b, uint16(len(flows)))
	b = binary.BigEndian.AppendUint32(b, e.uptime(now))
	b = binary.BigEndian.AppendUint32(b, uint32(now.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(now.Nanosecond()))
	b = binary.BigEndian.AppendUint32(b, e.flowSeq)
	b = append(b, 0, e.EngineID)            // engine type, engine id
	b = binary.BigEndian.AppendUint16(b, 0) // sampling interval
	for _, f := range flows {
		b = append(b, f.Key.Src.AsSlice()...)
		b = append(b, f.Key.Dst.AsSlice()...)
		b = append(b, 0, 0, 0, 0) // next hop
		idx := e.IfIndex
		if f.Key.IfIndex != 0 && f.Key.IfIndex <= 0xffff {
			idx = uint16(f.Key.IfIndex)
		}
		in, out := idx, uint16(0)
		if f.Direction == 1 {
			in, out = 0, idx
		}
		b = binary.BigEndian.AppendUint16(b, in)
		b = binary.BigEndian.AppendUint16(b, out)
		b = binary.BigEndian.AppendUint32(b, clamp32(f.Packets))
		b = binary.BigEndian.AppendUint32(b, clamp32(f.Bytes))
		b = binary.BigEndian.AppendUint32(b, e.uptime(f.First))
		b = binary.BigEndian.AppendUint32(b, e.uptime(f.Last))
		b = binary.BigEndian.AppendUint16(b, f.Key.SrcPort)
		b = binary.BigEndian.AppendUint16(b, f.Key.DstPort)
		b = append(b, 0, f.TCPFlags, f.Key.Proto, f.Tos)
		b = append(b, 0, 0, 0, 0) // src_as, dst_as
		b = append(b, 0, 0, 0, 0) // src_mask, dst_mask, pad2
	}
	e.flowSeq += uint32(len(flows))
	if _, err := e.conn.Write(b); err != nil {
		e.SendErrors++
		return err
	}
	e.PacketsSent++
	e.FlowsSent += uint64(len(flows))
	return nil
}
