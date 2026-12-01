package winif

import (
	"net/netip"
	"testing"
)

func TestFind(t *testing.T) {
	list := []Adapter{
		{Name: "Ethernet", Description: "Intel(R) Ethernet I219-V", GUID: "{AAA}", Up: true, IPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
		{Name: "Ethernet 2", Description: "Realtek USB GbE", GUID: "{BBB}", Up: true, IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		{Name: "Wi-Fi", Description: "Intel(R) Wi-Fi 6 AX201", GUID: "{CCC}", Up: true},
	}
	for spec, want := range map[string]string{
		"Ethernet": "{AAA}", "ethernet 2": "{BBB}", "192.168.1.10": "{AAA}", "10.0.0.5": "{BBB}",
		"{CCC}": "{CCC}", `\Device\NPF_{BBB}`: "{BBB}", "Realtek": "{BBB}", "AX201": "{CCC}",
	} {
		a, err := Find(list, spec)
		if err != nil || a.GUID != want {
			t.Errorf("Find(%q) = %v, %v; want %s", spec, a.GUID, err, want)
		}
	}
	if _, err := Find(list, "Intel"); err == nil {
		t.Error("ambiguous spec should fail")
	}
	if _, err := Find(list, "1.2.3.4"); err == nil {
		t.Error("unknown IP should fail")
	}
}

func TestSelectable(t *testing.T) {
	ip := []netip.Addr{netip.MustParseAddr("192.168.1.10")}
	cases := []struct {
		a    Adapter
		want bool
	}{
		{Adapter{Name: "Ethernet", Up: true, IPs: ip, Type: 6}, true},
		{Adapter{Name: "Ethernet", Description: "Intel(R) Ethernet I219-V", Type: 6}, true}, // disconnected physical
		{Adapter{Name: "Wi-Fi", Description: "Intel(R) Wi-Fi 6 AX200", Type: 71}, true},     // disconnected Wi-Fi
		{Adapter{Name: "Local Area Connection* 1", Description: "Microsoft Wi-Fi Direct Virtual Adapter", Type: 71}, false},
		{Adapter{Name: "Bluetooth Network Connection", Description: "Bluetooth Device (Personal Area Network)", Type: 6}, false},
		{Adapter{Name: "isatap", Type: 131}, false},               // tunnel, down
		{Adapter{Name: "VPN", Up: true, IPs: ip, Type: 53}, true}, // connected virtual
		{Adapter{Name: "Loopback Pseudo-Interface 1", Up: true, Loopback: true, IPs: ip, Type: 24}, false},
	}
	for _, c := range cases {
		if got := c.a.Selectable(); got != c.want {
			t.Errorf("%s (%s): Selectable = %v, want %v", c.a.Name, c.a.Description, got, c.want)
		}
	}
	if l := (Adapter{Name: "Ethernet", Type: 6}).Label(); l != "Ethernet  (disconnected)" {
		t.Errorf("label %q", l)
	}
}
