//go:build !windows

package winif

import (
	"net"
	"net/netip"
)

// List uses the portable net package on non-Windows systems (used for
// development and tests only).
func List() ([]Adapter, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Adapter
	for _, i := range ifs {
		a := Adapter{Name: i.Name, GUID: i.Name, IfIndex: uint32(i.Index),
			Up: i.Flags&net.FlagUp != 0, Loopback: i.Flags&net.FlagLoopback != 0}
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					a.IPs = append(a.IPs, ip.Unmap())
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}
