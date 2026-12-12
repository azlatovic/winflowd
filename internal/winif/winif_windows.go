//go:build windows

package winif

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// List returns all network adapters (GetAdaptersAddresses).
func List() ([]Adapter, error) {
	size := uint32(15000)
	var buf []byte
	for i := 0; i < 5; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|
				windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || i == 4 {
			return nil, err
		}
	}
	var out []Adapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		a := Adapter{
			Name:        windows.UTF16PtrToString(aa.FriendlyName),
			Description: windows.UTF16PtrToString(aa.Description),
			GUID:        windows.BytePtrToString(aa.AdapterName),
			IfIndex:     aa.IfIndex,
			Up:          aa.OperStatus == windows.IfOperStatusUp,
			Loopback:    aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
			HasGateway:  aa.FirstGatewayAddress != nil,
			Metric:      aa.Ipv4Metric,
			Type:        aa.IfType,
		}
		if a.IfIndex == 0 {
			a.IfIndex = aa.Ipv6IfIndex
		}
		for u := aa.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
				a.IPs = append(a.IPs, ip.Unmap())
				if p, err := ip.Unmap().Prefix(int(u.OnLinkPrefixLength)); err == nil {
					a.Prefixes = append(a.Prefixes, netip.PrefixFrom(ip.Unmap(), p.Bits()))
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}
