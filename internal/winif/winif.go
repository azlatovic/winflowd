// Package winif lists network adapters and finds the one used by the
// default route.
package winif

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Adapter describes one network adapter.
type Adapter struct {
	Name        string // friendly name, e.g. "Ethernet"
	Description string // driver description, e.g. "Intel(R) Ethernet Connection"
	GUID        string // "{...}" adapter GUID
	IfIndex     uint32
	IPs         []netip.Addr
	Prefixes    []netip.Prefix // IPs with their on-link prefix length
	Up          bool
	Loopback    bool
	HasGateway  bool
	Metric      uint32
	Type        uint32 // IANA ifType: 6 = Ethernet, 71 = Wi-Fi (IEEE 802.11)
}

// NPFName is the NDIS device name (\\Device\\NPF_{GUID}) used by pcap-style tools.
func (a Adapter) NPFName() string { return `\Device\NPF_` + a.GUID }

// IPv4 returns the adapter's IPv4 addresses.
func (a Adapter) IPv4() []netip.Addr {
	var out []netip.Addr
	for _, ip := range a.IPs {
		if ip.Is4() {
			out = append(out, ip)
		}
	}
	return out
}

// Label is a human readable one-line description for menus.
func (a Adapter) Label() string {
	ips := a.IPv4()
	s := a.Name
	if len(ips) > 0 {
		strs := make([]string, len(ips))
		for i, ip := range ips {
			strs[i] = ip.String()
		}
		s += " — " + strings.Join(strs, ", ")
	}
	if a.Description != "" && a.Description != a.Name {
		s += " (" + a.Description + ")"
	}
	if !a.Up || len(ips) == 0 {
		s += "  (disconnected)"
	}
	return s
}

// Usable reports whether the adapter is worth offering for IPv4 capture.
func (a Adapter) Usable() bool { return a.Up && !a.Loopback && len(a.IPv4()) > 0 }

// Selectable reports whether the adapter should be offered for capture: every
// connected adapter with IPv4, and physical Ethernet / Wi-Fi adapters that are
// currently disconnected (e.g. a laptop's Ethernet port while on Wi-Fi), but
// not virtual helper adapters that are never used for traffic.
func (a Adapter) Selectable() bool {
	if a.Loopback {
		return false
	}
	if a.Usable() {
		return true
	}
	if a.Up || (a.Type != 6 && a.Type != 71) {
		return false
	}
	d := strings.ToLower(a.Description + " " + a.Name)
	for _, noise := range []string{"wi-fi direct", "bluetooth", "kernel debug", "virtual adapter"} {
		if strings.Contains(d, noise) {
			return false
		}
	}
	return true
}

// DefaultRouteIP returns the local IPv4 address the OS would use to reach the
// internet. A UDP "connect" only consults the routing table; nothing is sent.
func DefaultRouteIP() (netip.Addr, error) {
	conn, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("unexpected local address %v", conn.LocalAddr())
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, fmt.Errorf("bad local address %v", ua.IP)
	}
	return ip.Unmap(), nil
}

// DefaultAdapter returns the index in list of the adapter carrying the
// default route, or -1.
func DefaultAdapter(list []Adapter) int {
	if ip, err := DefaultRouteIP(); err == nil {
		for i, a := range list {
			for _, x := range a.IPs {
				if x == ip {
					return i
				}
			}
		}
	}
	best := -1
	for i, a := range list {
		if a.Usable() && a.HasGateway && (best < 0 || a.Metric < list[best].Metric) {
			best = i
		}
	}
	if best < 0 {
		for i, a := range list {
			if a.Usable() {
				return i
			}
		}
	}
	return best
}

// Find resolves a user-supplied interface spec (friendly name, IP address,
// GUID, NPF device name or part of the description) against list.
func Find(list []Adapter, spec string) (Adapter, error) {
	spec = strings.TrimSpace(spec)
	if ip, err := netip.ParseAddr(spec); err == nil {
		for _, a := range list {
			for _, x := range a.IPs {
				if x == ip.Unmap() {
					return a, nil
				}
			}
		}
		return Adapter{}, fmt.Errorf("no adapter has address %s", spec)
	}
	for _, a := range list {
		if strings.EqualFold(a.Name, spec) || strings.EqualFold(a.GUID, spec) ||
			strings.EqualFold(a.NPFName(), spec) || strings.EqualFold(`\Device\`+a.GUID, spec) {
			return a, nil
		}
	}
	var m []Adapter
	for _, a := range list {
		if strings.Contains(strings.ToLower(a.Description), strings.ToLower(spec)) ||
			strings.Contains(strings.ToLower(a.Name), strings.ToLower(spec)) {
			m = append(m, a)
		}
	}
	switch len(m) {
	case 1:
		return m[0], nil
	case 0:
		return Adapter{}, fmt.Errorf("no adapter matches %q", spec)
	}
	return Adapter{}, fmt.Errorf("%q matches %d adapters, be more specific", spec, len(m))
}
