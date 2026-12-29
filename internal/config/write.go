package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Render produces a fully commented winflowd.ini for c (CRLF line endings,
// so it opens nicely in Notepad).
func Render(c Config) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	w("; =====================================================================")
	w(";  winflowd.ini - configuration for winflowd (NetFlow exporter for Windows)")
	w(";")
	w(";  After editing, restart the service:  sc stop winflowd  then  sc start winflowd")
	w(";  Comments start with ; or #.  Durations: 60, 60s, 15m, 24h, 7d ...")
	w("; =====================================================================")
	w("")
	w("[collector]")
	w("; NetFlow collector (IP address or FQDN), e.g. Graylog")
	w("server      = %s", iniValue(c.Server))
	w("; UDP port of the collector input (usually 2055 for NetFlow, 4739 for IPFIX)")
	w("port        = %d", c.Port)
	w("; Export protocol: netflow9 (recommended), ipfix, or netflow5 (IPv4 only)")
	w("protocol    = %s", c.Protocol)
	w("; Name of this source (default: computer name). Written to local data and logs.")
	w("source_name = %s", iniValue(c.SourceName))
	w("; Source ID = Observation Domain ID (0-4294967295), e.g. one number per site or")
	w("; department for grouping in the collector. NetFlow v9 / IPFIX: sent in every")
	w("; packet header and in every flow record (field 149 observationDomainId).")
	w("; NetFlow v5: sent as Engine ID (0-255).")
	w("source_id   = %d", c.SourceID)
	w("")
	w("[capture]")
	w("; Interfaces to capture on, comma-separated; the first one is the primary.")
	w("; Each can be: auto, interface name (e.g. Ethernet), interface IP address,")
	w("; number from \"winflowd.exe -list\" or part of the adapter description.")
	w("; auto (or empty) = the interface of the default route; it is re-checked every")
	w("; route_check and capture moves when the route moves (laptops: cable <-> Wi-Fi).")
	w("interfaces  = %s", iniValue(strings.Join(c.Interfaces, ", ")))
	w("route_check = %s", FormatDuration(c.RouteCheck))
	w("; Optional extra WinDivert filter, e.g.: tcp.DstPort != 3389 and tcp.SrcPort != 3389")
	w("; Syntax: https://reqrypt.org/windivert-doc.html#filter_language")
	w("filter      = %s", iniValue(c.BPF))
	w("; IPv6 flows: no = IPv4 only, yes = IPv4 + IPv6 (netflow9 and ipfix)")
	w("ipv6        = %s", yesno(c.IPv6))
	w("; Capture engine: ndis (default; packet capture built into Windows, no extra\n" +
		"; driver, works with security software that blocks WinDivert; 'filter' is not\n" +
		"; used) or windivert (WinDivert driver; supports 'filter')")
	w("engine      = %s", engineName(c.Engine))
	w("; Extra local addresses/networks used to decide flow direction, e.g. 10.0.0.0/8")
	w("local       = %s", c.Local)
	w("")
	w("[timeouts]")
	w("; Active flows (long connections) are exported at least this often")
	w("active   = %s", FormatDuration(c.Active))
	w("; A flow without packets for this long is exported and closed")
	w("inactive = %s", FormatDuration(c.Inactive))
	w("; A TCP flow is exported this long after FIN/RST")
	w("tcp_fin  = %s", FormatDuration(c.TCPFin))
	w("")
	w("[flows]")
	w("; Maximum flows kept in memory (the oldest are exported early when full)")
	w("max_flows = %d", c.MaxFlows)
	w("; Interface index used when the real Windows ifIndex is unknown")
	w("ifindex   = %d", c.IfIndex)
	w("")
	w("[export]")
	w("; Maximum NetFlow UDP packet size (bytes)")
	w("mtu               = %d", c.MaxPacket)
	w("; NetFlow v9 / IPFIX: how often templates are re-sent")
	w("template_packets  = %d", c.TmplPackets)
	w("template_interval = %s", FormatDuration(c.TmplInterval))
	w("; Forward filtering: yes = broadcast/multicast received from other computers\n" +
		"; is not sent to the collector (it is still stored locally). Avoids the same\n" +
		"; broadcast being reported by every computer in the network. DHCP is always sent.\n" +
		"; Default: yes.")
	w("forward_filter    = %s", yesno(c.ForwardFilter))
	w("")
	w("[storage]")
	w("; Store exported flows locally (CSV, one file per hour)")
	w("store_flows   = %s", yesno(c.StoreFlows))
	w("; Folder for locally stored flows")
	w("data_dir      = %s", c.DataDir)
	w("; How long local data is kept (default 24h)")
	w("retention     = %s", FormatDuration(c.Retention))
	w("; Folder for log files (one file per day)")
	w("log_dir       = %s", c.LogDir)
	w("; How long log files are kept")
	w("log_retention = %s", FormatDuration(c.LogRetention))
	w("")
	w("[log]")
	w("; Write every exported flow to the log: yes/no")
	w("verbose = %s", yesno(c.Verbose))
	w("; How often to log statistics (0 = never)")
	w("stats   = %s", FormatDuration(c.StatsEvery))
	return strings.ReplaceAll(b.String(), "\n", "\r\n")
}

// Save writes c to path atomically.
func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(Render(c)), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func engineName(e string) string {
	if e == "" {
		return "ndis"
	}
	return e
}

// iniValue quotes a value that would otherwise be cut by the parser: an
// inline comment starts at " ;" or " #", which adapter names such as
// "vEthernet (... ) #2 - Virtual Switch" contain.
func iniValue(v string) string {
	if strings.Contains(v, " ;") || strings.Contains(v, " #") || strings.Contains(v, "\t;") ||
		strings.Contains(v, "\t#") || strings.HasPrefix(v, "\"") || strings.HasPrefix(v, "'") {
		if !strings.Contains(v, "\"") {
			return "\"" + v + "\""
		}
		if !strings.Contains(v, "'") {
			return "'" + v + "'"
		}
	}
	return v
}
