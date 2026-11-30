package main

import (
	"net/netip"
	"sort"
	"time"
)

// FlowKey identifies a unidirectional flow (classic NetFlow 5-tuple).
type FlowKey struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	IfIndex          uint32 // Windows interface index the packet was captured on
}

// PacketInfo is the minimal information extracted from one captured packet.
type PacketInfo struct {
	Key      FlowKey
	Tos      uint8
	TCPFlags uint8
	Length   uint32 // L3 length (IP header + payload), as NetFlow counts it
	TS       time.Time
	Dir      int8 // 0 = inbound, 1 = outbound, -1 = unknown (decided by local addresses)
}

// Flow is one entry in the flow table.
type Flow struct {
	Key       FlowKey
	Tos       uint8
	TCPFlags  uint8 // OR of all TCP flags seen
	Direction uint8 // 0 = ingress, 1 = egress
	Packets   uint64
	Bytes     uint64
	First     time.Time
	Last      time.Time
	finAt     time.Time // set when FIN or RST was seen
}

// Timeouts control when flows are expired and exported.
type Timeouts struct {
	Inactive time.Duration // no packets for this long -> export
	Active   time.Duration // long-lived flows are cut and exported this often
	TCPFin   time.Duration // grace period after FIN/RST before export
}

const (
	tcpFIN = 0x01
	tcpRST = 0x04
)

// FlowTable tracks active flows. It is not safe for concurrent use:
// one goroutine owns it.
type FlowTable struct {
	flows   map[FlowKey]*Flow
	max     int
	t       Timeouts
	isLocal func(netip.Addr) bool

	Created uint64
	Evicted uint64 // flows force-expired because the table was full
}

func NewFlowTable(max int, t Timeouts, isLocal func(netip.Addr) bool) *FlowTable {
	if isLocal == nil {
		isLocal = func(netip.Addr) bool { return false }
	}
	return &FlowTable{flows: make(map[FlowKey]*Flow, 1024), max: max, t: t, isLocal: isLocal}
}

func (ft *FlowTable) Len() int { return len(ft.flows) }

// Update accounts one packet. If the table is full, the oldest flows are
// evicted and returned so the caller can export them.
func (ft *FlowTable) Update(p *PacketInfo) (evicted []*Flow) {
	f, ok := ft.flows[p.Key]
	if !ok {
		if ft.max > 0 && len(ft.flows) >= ft.max {
			evicted = ft.evictOldest(ft.max / 10)
		}
		f = &Flow{Key: p.Key, Tos: p.Tos, First: p.TS, Last: p.TS}
		if p.Dir >= 0 {
			f.Direction = uint8(p.Dir)
		} else if ft.isLocal(p.Key.Src) {
			f.Direction = 1
		}
		ft.flows[p.Key] = f
		ft.Created++
	}
	f.Packets++
	f.Bytes += uint64(p.Length)
	f.TCPFlags |= p.TCPFlags
	if p.TS.After(f.Last) {
		f.Last = p.TS
	}
	if p.TS.Before(f.First) {
		f.First = p.TS
	}
	if p.TCPFlags&(tcpFIN|tcpRST) != 0 && f.finAt.IsZero() {
		f.finAt = p.TS
	}
	return evicted
}

// Expire removes and returns all flows whose timeouts have passed at time now.
func (ft *FlowTable) Expire(now time.Time) []*Flow {
	var out []*Flow
	for k, f := range ft.flows {
		if now.Sub(f.Last) >= ft.t.Inactive ||
			now.Sub(f.First) >= ft.t.Active ||
			(!f.finAt.IsZero() && now.Sub(f.finAt) >= ft.t.TCPFin) {
			out = append(out, f)
			delete(ft.flows, k)
		}
	}
	return out
}

// Flush removes and returns every flow (used at shutdown).
func (ft *FlowTable) Flush() []*Flow {
	out := make([]*Flow, 0, len(ft.flows))
	for k, f := range ft.flows {
		out = append(out, f)
		delete(ft.flows, k)
	}
	return out
}

func (ft *FlowTable) evictOldest(n int) []*Flow {
	if n < 1 {
		n = 1
	}
	all := make([]*Flow, 0, len(ft.flows))
	for _, f := range ft.flows {
		all = append(all, f)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Last.Before(all[j].Last) })
	if n > len(all) {
		n = len(all)
	}
	out := all[:n]
	for _, f := range out {
		delete(ft.flows, f.Key)
	}
	ft.Evicted += uint64(n)
	return out
}
