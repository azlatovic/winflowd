// Package config reads and writes winflowd.ini.
package config

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Default UDP ports: 2055 for NetFlow, 4739 for IPFIX (IANA).
const (
	DefaultPort      = 2055
	DefaultIPFIXPort = 4739
)

// DefaultPortFor returns the usual collector port for a protocol.
func DefaultPortFor(protocol string) int {
	if p, _ := NormalizeProtocol(protocol); p == "ipfix" {
		return DefaultIPFIXPort
	}
	return DefaultPort
}

// Config holds every setting from winflowd.ini.
type Config struct {
	// [collector]
	Server     string
	Port       int
	Protocol   string // "netflow9", "netflow5" or "ipfix"
	SourceName string // name of this exporter (default: hostname)
	SourceID   uint

	// [capture]
	Interfaces []string      // "auto", friendly name, IP, number from -list or part of description
	RouteCheck time.Duration // how often "auto" re-checks the default route
	BPF        string        // extra WinDivert filter
	Engine     string        // capture engine: ndis (default) or windivert
	Promisc    bool          // accepted for compatibility, not used with WinDivert
	Snaplen    int
	IPv6       bool
	Local      string

	// [timeouts]
	Active   time.Duration
	Inactive time.Duration
	TCPFin   time.Duration

	// [flows] / [export]
	MaxFlows      int
	IfIndex       uint // fallback interface index (file replay, unknown adapter)
	MaxPacket     int
	TmplPackets   int
	TmplInterval  time.Duration
	ForwardFilter bool // don't send inbound broadcast/multicast to the collector

	// [storage]
	StoreFlows   bool
	DataDir      string
	Retention    time.Duration
	LogDir       string
	LogRetention time.Duration
	Verbose      bool
	StatsEvery   time.Duration
}

// Hostname returns the computer name, used as the default source name.
func Hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "winflowd"
	}
	return h
}

// ProgramDataDir is the base for data and logs (C:\ProgramData\winflowd on Windows).
func ProgramDataDir() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "winflowd")
	}
	return ""
}

// Default returns the built-in defaults.
func Default() Config {
	c := Config{
		Port:          DefaultPort,
		Protocol:      "netflow9",
		SourceName:    Hostname(),
		SourceID:      1,
		Snaplen:       256,
		RouteCheck:    30 * time.Second,
		Engine:        "ndis",
		ForwardFilter: true,
		Active:        60 * time.Second,
		Inactive:      15 * time.Second,
		TCPFin:        5 * time.Second,
		MaxFlows:      65536,
		IfIndex:       1,
		MaxPacket:     1400,
		TmplPackets:   20,
		TmplInterval:  60 * time.Second,
		StoreFlows:    true,
		Retention:     24 * time.Hour,
		LogRetention:  7 * 24 * time.Hour,
		StatsEvery:    5 * time.Minute,
	}
	if base := ProgramDataDir(); base != "" {
		c.DataDir = filepath.Join(base, "data")
		c.LogDir = filepath.Join(base, "logs")
	}
	return c
}

// ParseDuration accepts Go durations ("60s", "1m30s"), days ("1d", "7d12h")
// or a plain number of seconds.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(n * float64(time.Second)), nil
	}
	var days float64
	if i := strings.IndexByte(s, 'd'); i > 0 {
		n, err := strconv.ParseFloat(s[:i], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (use e.g. 60s, 15m, 24h, 7d)", s)
		}
		days, s = n, s[i+1:]
	}
	var d time.Duration
	if s != "" {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid duration %q (use e.g. 60s, 15m, 24h, 7d)", s)
		}
	}
	return d + time.Duration(days*24*float64(time.Hour)), nil
}

// FormatDuration prints a duration the way a human would write it in the ini.
func FormatDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	if d > 0 && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	if d > 0 && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return fmt.Sprintf("%gs", d.Seconds())
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "1", "yes", "y", "true", "on", "da":
		return true, nil
	case "0", "no", "n", "false", "off", "ne", "":
		return false, nil
	}
	return false, fmt.Errorf("invalid yes/no value %q", s)
}

// SplitList splits a comma-separated list and drops empty items.
func SplitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Load reads an .ini file into c. Unknown sections or keys are errors so
// that typos are noticed instead of silently ignored.
func Load(path string, c *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	str := func(p *string) func(string) error { return func(v string) error { *p = v; return nil } }
	dur := func(p *time.Duration) func(string) error {
		return func(v string) error {
			d, err := ParseDuration(v)
			if err == nil {
				*p = d
			}
			return err
		}
	}
	boolean := func(p *bool) func(string) error {
		return func(v string) error {
			b, err := parseBool(v)
			if err == nil {
				*p = b
			}
			return err
		}
	}
	integer := func(p *int) func(string) error {
		return func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("invalid number %q", v)
			}
			*p = n
			return nil
		}
	}
	uinteger := func(p *uint) func(string) error {
		return func(v string) error {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return fmt.Errorf("invalid number %q", v)
			}
			*p = uint(n)
			return nil
		}
	}
	// "interface"/"ip" (v0.2) and "interfaces" all feed the same list;
	// whatever was set first in the file is the primary interface.
	var ifaceSeen bool
	ifaces := func(v string) error {
		if !ifaceSeen {
			c.Interfaces = nil
			ifaceSeen = true
		}
		c.Interfaces = append(c.Interfaces, SplitList(v)...)
		return nil
	}

	keys := map[string]func(string) error{
		"collector.server":      str(&c.Server),
		"collector.port":        integer(&c.Port),
		"collector.protocol":    str(&c.Protocol),
		"collector.source_name": str(&c.SourceName),
		"collector.source_id":   uinteger(&c.SourceID),

		"capture.interfaces":  ifaces,
		"capture.interface":   ifaces,
		"capture.ip":          ifaces,
		"capture.route_check": dur(&c.RouteCheck),
		"capture.filter":      str(&c.BPF),
		"capture.promisc":     boolean(&c.Promisc),
		"capture.snaplen":     integer(&c.Snaplen),
		"capture.ipv6":        boolean(&c.IPv6),
		"capture.engine":      str(&c.Engine),
		"capture.local":       str(&c.Local),

		"timeouts.active":   dur(&c.Active),
		"timeouts.inactive": dur(&c.Inactive),
		"timeouts.tcp_fin":  dur(&c.TCPFin),

		"flows.max_flows": integer(&c.MaxFlows),
		"flows.ifindex":   uinteger(&c.IfIndex),

		"export.mtu":               integer(&c.MaxPacket),
		"export.template_packets":  integer(&c.TmplPackets),
		"export.template_interval": dur(&c.TmplInterval),
		"export.forward_filter":    boolean(&c.ForwardFilter),

		"storage.store_flows":   boolean(&c.StoreFlows),
		"storage.data_dir":      str(&c.DataDir),
		"storage.retention":     dur(&c.Retention),
		"storage.log_dir":       str(&c.LogDir),
		"storage.log_retention": dur(&c.LogRetention),

		"log.dir":     str(&c.LogDir),
		"log.verbose": boolean(&c.Verbose),
		"log.stats":   dur(&c.StatsEvery),
	}

	section := ""
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if ln == 1 {
			line = strings.TrimPrefix(line, "\uFEFF") // UTF-8 BOM from Notepad
		}
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") {
				return fmt.Errorf("%s:%d: bad section header %q", path, ln, line)
			}
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s:%d: expected key = value", path, ln)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = stripValue(v)
		set, ok := keys[section+"."+k]
		if !ok {
			return fmt.Errorf("%s:%d: unknown setting %q in section [%s]", path, ln, k, section)
		}
		if err := set(v); err != nil {
			return fmt.Errorf("%s:%d: %s: %v", path, ln, k, err)
		}
	}
	return sc.Err()
}

// stripValue trims whitespace, removes an inline comment (" ;" or " #")
// and surrounding quotes.
func stripValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if i := strings.IndexByte(v[1:], v[0]); i >= 0 {
			return v[1 : i+1]
		}
	}
	for _, sep := range []string{" ;", "\t;", " #", "\t#"} {
		if i := strings.Index(v, sep); i >= 0 {
			v = v[:i]
		}
	}
	return strings.TrimSpace(v)
}

// NormalizeProtocol maps user spellings to "netflow9" / "netflow5".
func NormalizeProtocol(p string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "netflow9", "netflow_v9", "netflow v9", "nf9", "v9", "9":
		return "netflow9", nil
	case "netflow5", "netflow_v5", "netflow v5", "nf5", "v5", "5":
		return "netflow5", nil
	case "ipfix", "netflow10", "netflow_v10", "v10", "10":
		return "ipfix", nil
	}
	return "", fmt.Errorf("unknown protocol %q (use netflow9, netflow5 or ipfix)", p)
}

// ValidHost reports whether s is an IP address or a syntactically valid
// host name / FQDN.
func ValidHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	s = strings.TrimSuffix(s, ".")
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// Normalize checks the merged configuration.
func (c *Config) Normalize() error {
	if c.Server == "" {
		return fmt.Errorf("no collector configured: set [collector] server in winflowd.ini or use -n host:port")
	}
	if !ValidHost(c.Server) {
		return fmt.Errorf("collector server %q is not a valid IP address or host name", c.Server)
	}
	switch e := strings.ToLower(strings.TrimSpace(c.Engine)); e {
	case "windivert":
		c.Engine = "windivert"
	case "", "ndis":
		c.Engine = "ndis"
	default:
		return fmt.Errorf("unknown capture engine %q (use ndis or windivert)", c.Engine)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("collector port %d out of range", c.Port)
	}
	p, err := NormalizeProtocol(c.Protocol)
	if err != nil {
		return err
	}
	c.Protocol = p
	if p == "netflow5" {
		c.IPv6 = false // NetFlow v5 can only carry IPv4
		if c.SourceID > 255 {
			return fmt.Errorf("source_id %d is too large for netflow5 (Engine ID is 0-255)", c.SourceID)
		}
	}
	if c.SourceID > 0xFFFFFFFF {
		return fmt.Errorf("source_id %d is too large (0-4294967295)", c.SourceID)
	}
	if strings.TrimSpace(c.SourceName) == "" {
		c.SourceName = Hostname()
	}
	if c.MaxPacket < 200 || c.MaxPacket > 65000 {
		return fmt.Errorf("mtu must be between 200 and 65000")
	}
	if c.Inactive <= 0 || c.Active <= 0 || c.TCPFin <= 0 {
		return fmt.Errorf("timeouts must be positive")
	}
	if c.MaxFlows < 1 {
		return fmt.Errorf("max_flows must be at least 1")
	}
	if c.StoreFlows && c.Retention <= 0 {
		return fmt.Errorf("retention must be positive")
	}
	if c.RouteCheck < time.Second {
		c.RouteCheck = 30 * time.Second
	}
	if c.Snaplen < 64 {
		c.Snaplen = 64
	}
	seen := map[string]bool{}
	var ifs []string
	for _, i := range c.Interfaces {
		if k := strings.ToLower(i); !seen[k] {
			seen[k] = true
			ifs = append(ifs, i)
		}
	}
	c.Interfaces = ifs
	return nil
}

// AutoInterface reports whether the primary interface follows the default route.
func (c *Config) AutoInterface() bool {
	if len(c.Interfaces) == 0 {
		return true
	}
	for _, i := range c.Interfaces {
		if strings.EqualFold(i, "auto") {
			return true
		}
	}
	return false
}

// CollectorAddr returns host:port.
func (c *Config) CollectorAddr() string {
	return net.JoinHostPort(c.Server, strconv.Itoa(c.Port))
}

// DefaultPath is winflowd.ini next to the executable.
func DefaultPath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "winflowd.ini")
}
