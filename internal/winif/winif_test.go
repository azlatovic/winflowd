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
