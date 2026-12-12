package main

import "net/netip"

// forwardFilter decides which flows are not sent to the collector when
// forward_filter = yes. Every computer in a network receives the same
// broadcast/multicast packets, so with winflowd on many computers each such
// packet would be reported once per computer. With the filter, only the
// sender reports it (its outbound flow); received copies stay in the local
// data only. DHCP is always forwarded (rogue DHCP detection).
type forwardFilter struct {
	bcast map[netip.Addr]bool // directed broadcast addresses of local subnets
}

var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func newForwardFilter(prefixes []netip.Prefix) *forwardFilter {
	ff := &forwardFilter{}
	ff.setPrefixes(prefixes)
	return ff
}

// setPrefixes recomputes the directed broadcast addresses (e.g. 192.168.1.255
// for 192.168.1.10/24). Called again when addresses may have changed.
func (ff *forwardFilter) setPrefixes(prefixes []netip.Prefix) {
	m := make(map[netip.Addr]bool)
	for _, p := range prefixes {
		if !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
			continue
		}
		a := p.Addr().As4()
		host := uint32(1)<<(32-p.Bits()) - 1
		v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		v |= host
		m[netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})] = true
	}
	ff.bcast = m
}

// drop reports whether the flow is received broadcast/multicast that should
// not be sent to the collector.
func (ff *forwardFilter) drop(f *Flow) bool {
	if f.Direction != 0 { // only inbound copies; the sender still reports it
		return false
	}
	if f.Key.Proto == 17 && (f.Key.DstPort == 67 || f.Key.DstPort == 68) {
		return false // DHCP
	}
	d := f.Key.Dst
	return d.IsMulticast() || d == limitedBroadcast || ff.bcast[d]
}

// filter splits flows into those to send; dropped counts the rest.
func (ff *forwardFilter) filter(flows []*Flow) (send []*Flow, dropped int) {
	if ff == nil {
		return flows, 0
	}
	send = flows[:0:0]
	for _, f := range flows {
		if ff.drop(f) {
			dropped++
			continue
		}
		send = append(send, f)
	}
	return send, dropped
}
