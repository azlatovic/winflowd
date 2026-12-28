package main

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Decoder turns raw frames into PacketInfo using gopacket's fast,
// allocation-free DecodingLayerParser.
type Decoder struct {
	p4, p6, main *gopacket.DecodingLayerParser
	raw          bool

	eth   layers.Ethernet
	dot1q layers.Dot1Q
	lo    layers.Loopback
	ip4   layers.IPv4
	ip6   layers.IPv6
	ext   layers.IPv6ExtensionSkipper
	tcp   layers.TCP
	udp   layers.UDP
	icmp4 layers.ICMPv4
	icmp6 layers.ICMPv6

	decoded []gopacket.LayerType
}

func NewDecoder(lt layers.LinkType) (*Decoder, error) {
	d := &Decoder{decoded: make([]gopacket.LayerType, 0, 8)}
	mk := func(first gopacket.LayerType) *gopacket.DecodingLayerParser {
		p := gopacket.NewDecodingLayerParser(first,
			&d.eth, &d.dot1q, &d.lo, &d.ip4, &d.ip6, &d.ext,
			&d.tcp, &d.udp, &d.icmp4, &d.icmp6)
		p.IgnoreUnsupported = true
		return p
	}
	switch lt {
	case layers.LinkTypeEthernet:
		d.main = mk(layers.LayerTypeEthernet)
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		d.main = mk(layers.LayerTypeLoopback)
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 12: // 12 = DLT_RAW on some OSes
		d.raw = true
		d.p4 = mk(layers.LayerTypeIPv4)
		d.p6 = mk(layers.LayerTypeIPv6)
	default:
		return nil, fmt.Errorf("unsupported link type %v (%d)", lt, int(lt))
	}
	return d, nil
}

// Decode extracts flow information. ok=false means the frame was not IP.
// Decode parses the headers. wire is the packet length on the wire when
// data holds only the first bytes of it (0 = len(data)).
func (d *Decoder) Decode(data []byte, wire uint32, ts time.Time) (pi PacketInfo, ok bool) {
	if wire < uint32(len(data)) {
		wire = uint32(len(data))
	}
	p := d.main
	if d.raw {
		if len(data) == 0 {
			return pi, false
		}
		if data[0]>>4 == 6 {
			p = d.p6
		} else {
			p = d.p4
		}
	}
	// Errors (e.g. truncated L4 header) are fine: we use whatever was decoded.
	_ = p.DecodeLayers(data, &d.decoded)

	pi.TS = ts
	var haveIP bool
	for _, t := range d.decoded {
		switch t {
		case layers.LayerTypeIPv4:
			src, ok1 := netip.AddrFromSlice(d.ip4.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip4.DstIP)
			if !ok1 || !ok2 {
				return pi, false
			}
			pi.Key.Src, pi.Key.Dst = src.Unmap(), dst.Unmap()
			pi.Key.Proto = uint8(d.ip4.Protocol)
			pi.Tos = d.ip4.TOS
			pi.Length = uint32(d.ip4.Length)
			haveIP = true
		case layers.LayerTypeIPv6:
			src, ok1 := netip.AddrFromSlice(d.ip6.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip6.DstIP)
			if !ok1 || !ok2 {
				return pi, false
			}
			pi.Key.Src, pi.Key.Dst = src, dst
			pi.Key.Proto = uint8(d.ip6.NextHeader)
			if d.ip6.HopByHop != nil { // gopacket parses hop-by-hop inside the IPv6 layer
				pi.Key.Proto = uint8(d.ip6.HopByHop.NextHeader)
			}
			pi.Tos = d.ip6.TrafficClass
			pi.Length = uint32(d.ip6.Length) + 40
			haveIP = true
		case layers.LayerTypeIPv6HopByHop, layers.LayerTypeIPv6Routing,
			layers.LayerTypeIPv6Fragment, layers.LayerTypeIPv6Destination:
			pi.Key.Proto = uint8(d.ext.NextHeader)
		case layers.LayerTypeTCP:
			pi.Key.Proto = 6
			pi.Key.SrcPort, pi.Key.DstPort = uint16(d.tcp.SrcPort), uint16(d.tcp.DstPort)
			pi.TCPFlags = tcpFlags(&d.tcp)
		case layers.LayerTypeUDP:
			pi.Key.Proto = 17
			pi.Key.SrcPort, pi.Key.DstPort = uint16(d.udp.SrcPort), uint16(d.udp.DstPort)
		case layers.LayerTypeICMPv4:
			// Cisco convention: ICMP type/code carried in the destination port.
			pi.Key.Proto = 1
			pi.Key.DstPort = uint16(d.icmp4.TypeCode)
		case layers.LayerTypeICMPv6:
			pi.Key.Proto = 58
			pi.Key.DstPort = uint16(d.icmp6.TypeCode)
		}
	}
	// For raw IP captures (WinDivert) the captured length is the real L3 size;
	// it also covers large-send-offload packets whose IP length may be 0.
	if d.raw && wire > pi.Length {
		pi.Length = wire
	}
	// Ethernet frames (NDIS capture): large-send-offload packets are longer
	// than their IP length says (or it is 0). Small differences are Ethernet
	// padding or a VLAN tag and are ignored.
	if !d.raw && haveIP && wire > 14 {
		if l3 := wire - 14; pi.Length == 0 || l3 > pi.Length+64 {
			pi.Length = l3
		}
	}
	return pi, haveIP
}

func tcpFlags(t *layers.TCP) uint8 {
	var f uint8
	if t.FIN {
		f |= 0x01
	}
	if t.SYN {
		f |= 0x02
	}
	if t.RST {
		f |= 0x04
	}
	if t.PSH {
		f |= 0x08
	}
	if t.ACK {
		f |= 0x10
	}
	if t.URG {
		f |= 0x20
	}
	if t.ECE {
		f |= 0x40
	}
	if t.CWR {
		f |= 0x80
	}
	return f
}
