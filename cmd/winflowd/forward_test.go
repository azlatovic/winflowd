package main

import (
	"net/netip"
	"testing"
)

func fl(dir uint8, proto uint8, dst string, dport uint16) *Flow {
	return &Flow{Direction: dir, Key: FlowKey{
		Src: netip.MustParseAddr("192.168.1.20"), Dst: netip.MustParseAddr(dst),
		SrcPort: 5000, DstPort: dport, Proto: proto}}
}

func TestForwardFilter(t *testing.T) {
	ff := newForwardFilter([]netip.Prefix{
		netip.MustParsePrefix("192.168.1.10/24"),
		netip.MustParsePrefix("10.20.0.5/22"),
		netip.MustParsePrefix("fe80::1/64"),
	})
	cases := []struct {
		name string
		f    *Flow
		drop bool
	}{
		{"inbound SSDP multicast", fl(0, 17, "239.255.255.250", 1900), true},
		{"inbound LLMNR", fl(0, 17, "224.0.0.252", 5355), true},
		{"inbound IGMP", fl(0, 2, "224.0.0.22", 0), true},
		{"inbound limited broadcast", fl(0, 17, "255.255.255.255", 17500), true},
		{"inbound NetBIOS subnet broadcast /24", fl(0, 17, "192.168.1.255", 137), true},
		{"inbound subnet broadcast /22", fl(0, 17, "10.20.3.255", 138), true},
		{"inbound IPv6 multicast", fl(0, 58, "ff02::1", 0), true},
		{"inbound DHCP offer broadcast kept", fl(0, 17, "255.255.255.255", 68), false},
		{"inbound DHCP to server kept", fl(0, 17, "255.255.255.255", 67), false},
		{"outbound SSDP kept (sender reports)", fl(1, 17, "239.255.255.250", 1900), false},
		{"outbound subnet broadcast kept", fl(1, 17, "192.168.1.255", 137), false},
		{"inbound unicast kept", fl(0, 6, "192.168.1.10", 445), false},
		{"inbound unicast NetBIOS kept", fl(0, 17, "192.168.1.10", 137), false},
		{"x.x.x.255 in a /22 is a normal host", fl(0, 6, "10.20.1.255", 443), false},
	}
	for _, c := range cases {
		if got := ff.drop(c.f); got != c.drop {
			t.Errorf("%s: drop = %v, want %v", c.name, got, c.drop)
		}
	}

	send, dropped := ff.filter([]*Flow{cases[0].f, cases[7].f, cases[11].f})
	if len(send) != 2 || dropped != 1 {
		t.Fatalf("filter: send %d dropped %d", len(send), dropped)
	}
	var none *forwardFilter
	if s, d := none.filter([]*Flow{cases[0].f}); len(s) != 1 || d != 0 {
		t.Fatal("nil filter must forward everything")
	}
}
