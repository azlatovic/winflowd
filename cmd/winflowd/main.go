// winflowd - a small softflowd-style NetFlow exporter for Windows.
//
// It captures this host's traffic with WinDivert on one or more interfaces,
// aggregates packets into unidirectional flows, exports them as NetFlow v9 or
// v5 over UDP (e.g. to a Graylog "NetFlow UDP" input) and keeps a local CSV
// copy with a configurable retention. Settings come from winflowd.ini.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"winflowd/internal/cliargs"
	"winflowd/internal/config"
)

var version = "dev" // set at build time: -ldflags "-X main.version=..."

// Indirections so tests can simulate interfaces and route changes.
var (
	captureEngine     = "ndis" // set from the configuration in run()
	verboseLog        bool
	openLiveFn        = openLive
	wantedIfIndexesFn = wantedIfIndexes
)

type options struct {
	cfgPath   string
	collector string
	ifaces    string
	readFile  string
	list      bool
	version   bool
	noStore   bool
}

func main() {
	c := config.Default()
	var o options

	// -c must be known before the other flags so that the file provides
	// defaults and the remaining flags override it.
	args := cliargs.Normalize(os.Args[1:], winflowdOptions())
	o.cfgPath = findConfigArg(args)
	explicit := o.cfgPath != ""
	if !explicit {
		o.cfgPath = config.DefaultPath()
	}
	if abs, err := filepath.Abs(o.cfgPath); err == nil {
		o.cfgPath = abs
	}
	cfgLoaded := false
	if _, err := os.Stat(o.cfgPath); err == nil {
		exitOn(config.Load(o.cfgPath, &c))
		cfgLoaded = true
	} else if explicit {
		exitOn(fmt.Errorf("config file: %w", err))
	}

	fs := flag.NewFlagSet("winflowd", flag.ContinueOnError)
	fs.StringVar(&o.cfgPath, "c", o.cfgPath, "configuration file (default: winflowd.ini next to the exe)")
	fs.BoolVar(&o.list, "list", false, "list capture interfaces and exit")
	fs.StringVar(&o.readFile, "r", "", "read packets from a .pcap/.pcapng file instead of live capture")
	fs.StringVar(&o.collector, "n", "", "collector host:port (overrides [collector] server/port)")
	fs.StringVar(&o.ifaces, "i", "", "comma-separated interfaces (overrides [capture] interfaces)")
	fs.StringVar(&c.Protocol, "proto", c.Protocol, "export protocol: netflow9, netflow5 or ipfix")
	fs.StringVar(&c.SourceName, "source-name", c.SourceName, "name of this exporter")
	fs.UintVar(&c.SourceID, "source-id", c.SourceID, "Source ID / Observation Domain ID (netflow5: Engine ID 0-255)")
	fs.StringVar(&c.BPF, "f", c.BPF, "extra WinDivert filter, e.g. \"tcp.DstPort != 3389\"")
	fs.BoolVar(&c.IPv6, "ipv6", c.IPv6, "also export IPv6 flows (netflow9 only)")
	fs.BoolVar(&c.ForwardFilter, "forward-filter", c.ForwardFilter, "do not send broadcast/multicast received from other computers (kept locally)")
	fs.DurationVar(&c.Inactive, "inactive", c.Inactive, "inactive flow timeout")
	fs.DurationVar(&c.Active, "active", c.Active, "active flow timeout")
	fs.DurationVar(&c.TCPFin, "fin", c.TCPFin, "TCP FIN/RST timeout")
	fs.StringVar(&c.DataDir, "data-dir", c.DataDir, "directory for locally stored flows")
	fs.StringVar(&c.LogDir, "log-dir", c.LogDir, "directory for log files (empty = console only)")
	fs.Func("retention", "how long local flow files are kept, e.g. 24h or 2d (default from ini: "+config.FormatDuration(c.Retention)+")", func(s string) error {
		d, err := config.ParseDuration(s)
		c.Retention = d
		return err
	})
	fs.BoolVar(&o.noStore, "no-store", false, "do not store flows locally")
	fs.BoolVar(&c.Verbose, "v", c.Verbose, "verbose: log every exported flow")
	fs.StringVar(&c.Engine, "engine", c.Engine, "capture engine: ndis (built into Windows, default) or windivert")
	fs.DurationVar(&c.StatsEvery, "stats", c.StatsEvery, "log statistics this often (0 = never)")
	fs.BoolVar(&o.version, "version", false, "print version and exit")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "winflowd %s - NetFlow v9/v5 and IPFIX exporter for Windows (WinDivert)\n\n", version)
		fmt.Fprintf(out, "Usage:\n  winflowd -list                 list interfaces\n")
		fmt.Fprintf(out, "  winflowd [-c file.ini] [opts]   run in the console (Ctrl+C to stop)\n\n")
		fmt.Fprintf(out, "Normally winflowd runs as a Windows service installed by winflowd-setup.exe.\n")
		fmt.Fprintf(out, "Settings come from winflowd.ini; options below override it.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if o.version {
		fmt.Println("winflowd", version)
		return
	}
	if o.list {
		exitOn(listInterfaces())
		return
	}
	if o.collector != "" {
		h, p, err := net.SplitHostPort(o.collector)
		if err != nil {
			exitOn(fmt.Errorf("-n %q: expected host:port", o.collector))
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			exitOn(fmt.Errorf("-n %q: bad port", o.collector))
		}
		c.Server, c.Port = h, n
	}
	if o.ifaces != "" {
		c.Interfaces = config.SplitList(o.ifaces)
	}
	if o.noStore {
		c.StoreFlows = false
	}
	exitOn(c.Normalize())

	service := isWindowsService()
	if service && c.LogDir == "" {
		if exe, err := os.Executable(); err == nil {
			c.LogDir = filepath.Join(filepath.Dir(exe), "logs")
		}
	}
	setupLog(&c, !service)
	if cfgLoaded {
		log.Printf("config: %s", o.cfgPath)
	} else {
		log.Printf("config: %s not found, using defaults and command-line options", o.cfgPath)
	}

	if service {
		exitOn(runAsService(func(ctx context.Context) error { return run(ctx, &c, o) }))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, &c, o); err != nil {
		log.Fatal(err)
	}
}

// winflowdOptions lists the options for Windows-style parsing (/list, /c:x).
func winflowdOptions() []string {
	k := []string{"c", "r", "n", "i", "proto", "source-name", "source-id", "f", "inactive", "active", "fin",
		"data-dir", "log-dir", "retention", "stats", "engine", "help", "h"}
	for _, b := range []string{"list", "ipv6", "forward-filter", "no-store", "v", "version"} {
		k = append(k, cliargs.Bool(b)...)
	}
	return k
}

func findConfigArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := strings.TrimPrefix(args[i], "-")
		a = strings.TrimPrefix(a, "-")
		if a == "c" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "c=") {
			return a[2:]
		}
	}
	return ""
}

func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "winflowd:", err)
		log.Print(err)
		os.Exit(1)
	}
}

// setupLog writes to daily files in LogDir (if set) and, in console mode,
// also to stderr.
func setupLog(c *config.Config, console bool) {
	log.SetFlags(log.LstdFlags)
	var ws []io.Writer
	if console {
		ws = append(ws, os.Stderr)
	}
	if c.LogDir != "" {
		if dl, err := newDailyLog(c.LogDir, c.LogRetention); err == nil {
			ws = append(ws, dl)
		} else {
			fmt.Fprintf(os.Stderr, "winflowd: cannot write logs to %s: %v\n", c.LogDir, err)
		}
	}
	if len(ws) == 0 {
		ws = append(ws, os.Stderr)
	}
	log.SetOutput(io.MultiWriter(ws...))
}

// localMatcher builds the "is this address mine?" test used for DIRECTION.
func localMatcher(addrs []netip.Addr, extra string) (func(netip.Addr) bool, error) {
	set := map[netip.Addr]bool{}
	for _, a := range addrs {
		set[a] = true
	}
	var prefixes []netip.Prefix
	for _, s := range config.SplitList(extra) {
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			set[a.Unmap()] = true
		} else {
			return nil, fmt.Errorf("local: bad address or prefix %q", s)
		}
	}
	return func(a netip.Addr) bool {
		if set[a] {
			return true
		}
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}, nil
}

type counters struct {
	packets, nonIP, ipv6, self, chanDrops, notForwarded atomic.Uint64
}

// resolveCollector retries until the collector name resolves (DNS may not be
// ready yet right after boot).
func resolveCollector(ctx context.Context, addr string) (*net.UDPAddr, error) {
	for attempt := 0; ; attempt++ {
		raddr, err := net.ResolveUDPAddr("udp4", addr)
		if err == nil {
			return raddr, nil
		}
		if attempt == 0 || attempt%10 == 0 {
			log.Printf("cannot resolve collector %s: %v (retrying every 10 s)", addr, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
}

func run(ctx context.Context, c *config.Config, o options) error {
	raddr, err := resolveCollector(ctx, c.CollectorAddr())
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return fmt.Errorf("collector socket: %w", err)
	}
	defer conn.Close()
	collIP, _ := addrFromIP(raddr.IP)
	collPort := uint16(raddr.Port)

	// Open the capture source.
	live := o.readFile == ""
	captureEngine, verboseLog = c.Engine, c.Verbose
	if live && c.Engine == "ndis" && c.BPF != "" {
		log.Printf("capture engine ndis: the 'filter' setting is not used")
	}
	var src PacketSource
	var ifs []LiveInfo
	var filter string
	if live {
		waited, lastWaitLog := false, time.Time{}
		for {
			src, ifs, filter, err = openLiveFn(c.Interfaces, c.IPv6, c.BPF)
			if err == nil {
				break
			}
			// Right after boot (Automatic start) adapters and the default route
			// may not be up yet: wait for them instead of failing.
			if !errors.Is(err, errNoDefaultRoute) && !errors.Is(err, errIfaceUnavailable) {
				return err
			}
			if !waited || time.Since(lastWaitLog) >= 5*time.Minute {
				log.Printf("%v - waiting for the interface / network to come up", err)
				waited, lastWaitLog = true, time.Now()
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(min(5*time.Second, c.RouteCheck)):
			}
		}
	} else {
		if src, err = openFile(o.readFile); err != nil {
			return err
		}
		info := LiveInfo{FriendlyName: "file", IfIndex: uint32(c.IfIndex)}
		for _, s := range c.Interfaces { // IPs given in the ini count as local
			if ip, err := netip.ParseAddr(s); err == nil {
				info.Addrs = append(info.Addrs, ip.Unmap())
			}
		}
		ifs = []LiveInfo{info}
	}
	dec, err := NewDecoder(src.LinkType())
	if err != nil {
		src.Close()
		return err
	}

	var localAddrs []netip.Addr
	ifNames := map[uint32]string{}
	for _, i := range ifs {
		localAddrs = append(localAddrs, i.Addrs...)
		ifNames[i.IfIndex] = i.FriendlyName
	}
	isLocal, err := localMatcher(localAddrs, c.Local)
	if err != nil {
		return err
	}
	table := NewFlowTable(c.MaxFlows, Timeouts{Inactive: c.Inactive, Active: c.Active, TCPFin: c.TCPFin}, isLocal)

	var exp FlowExporter
	protoName := "NetFlow v9"
	if c.Protocol == "ipfix" {
		ex := NewIPFIXExporter(conn)
		ex.DomainID = uint32(c.SourceID)
		ex.IfIndex = uint32(c.IfIndex)
		ex.MaxSize = c.MaxPacket
		ex.TmplPackets = c.TmplPackets
		ex.TmplInterval = c.TmplInterval
		exp, protoName = ex, "IPFIX"
	} else if c.Protocol == "netflow5" {
		e5 := NewV5Exporter(conn)
		e5.EngineID = uint8(c.SourceID)
		e5.IfIndex = uint16(c.IfIndex)
		e5.MaxSize = c.MaxPacket
		exp, protoName = e5, "NetFlow v5"
	} else {
		e9 := NewExporter(conn)
		e9.SourceID = uint32(c.SourceID)
		e9.IfIndex = uint32(c.IfIndex)
		e9.MaxSize = c.MaxPacket
		e9.TmplPackets = c.TmplPackets
		e9.TmplInterval = c.TmplInterval
		exp = e9
	}
	exp.SetBoot(time.Now())

	var store *FlowStore
	if c.StoreFlows && c.DataDir != "" {
		if store, err = NewFlowStore(c.DataDir, c.SourceName, c.Retention, ifNames); err != nil {
			return err
		}
		defer store.Close()
	}
	// Local CSV writes run in their own goroutine, so that a slow disk (e.g.
	// during a backup) never holds up packet processing.
	var storeCh chan []*Flow
	if store != nil {
		storeCh = make(chan []*Flow, 4096)
		storeDone := make(chan struct{})
		go func() {
			defer close(storeDone)
			for flows := range storeCh {
				if err := store.Write(flows); err != nil {
					log.Printf("local store error: %v", err)
				}
			}
		}()
		defer func() { close(storeCh); <-storeDone }()
	}

	families := "IPv4 only"
	if c.IPv6 {
		families = "IPv4 + IPv6"
	}
	log.Printf("winflowd %s starting: source %q, %s (%s) to %s, timeouts active %s inactive %s tcp_fin %s",
		version, c.SourceName, protoName, families, raddr,
		config.FormatDuration(c.Active), config.FormatDuration(c.Inactive), config.FormatDuration(c.TCPFin))
	if live {
		logCapture(ifs, filter, c.AutoInterface())
	} else {
		log.Printf("reading %s", o.readFile)
	}
	if store != nil {
		log.Printf("storing flows in %s (retention %s)", c.DataDir, config.FormatDuration(c.Retention))
	}

	var cnt counters
	var ff *forwardFilter
	if c.ForwardFilter {
		ff = newForwardFilter(localPrefixes())
		log.Printf("forward filtering on: broadcast/multicast received from other computers is stored locally but not sent")
	}
	export := func(flows []*Flow, now time.Time) {
		if len(flows) == 0 {
			return
		}
		if c.Verbose {
			for _, f := range flows {
				log.Printf("flow if%d %s:%d -> %s:%d proto %d dir %d pkts %d bytes %d flags 0x%02x dur %s",
					f.Key.IfIndex, f.Key.Src, f.Key.SrcPort, f.Key.Dst, f.Key.DstPort, f.Key.Proto, f.Direction,
					f.Packets, f.Bytes, f.TCPFlags, f.Last.Sub(f.First).Round(time.Millisecond))
			}
		}
		send, dropped := ff.filter(flows)
		cnt.notForwarded.Add(uint64(dropped))
		if len(send) > 0 {
			if err := exp.Export(send, now); err != nil {
				log.Printf("export error: %v", err)
			}
		}
		if storeCh != nil {
			storeCh <- flows
		}
	}
	defaultIf := ifs[0].IfIndex
	accept := func(dec *Decoder, p Packet) (PacketInfo, bool) {
		cnt.packets.Add(1)
		pi, ok := dec.Decode(p.Data, p.Len, p.TS)
		if !ok {
			cnt.nonIP.Add(1)
			return pi, false
		}
		if !c.IPv6 && !pi.Key.Src.Is4() {
			cnt.ipv6.Add(1)
			return pi, false
		}
		// Don't account our own NetFlow export packets.
		if pi.Key.Proto == 17 && pi.Key.Dst == collIP && pi.Key.DstPort == collPort {
			cnt.self.Add(1)
			return pi, false
		}
		pi.Dir = p.Dir
		pi.Key.IfIndex = p.IfIndex
		if pi.Key.IfIndex == 0 {
			pi.Key.IfIndex = defaultIf
		}
		return pi, true
	}
	var captureLoss func() string // extra loss counters of the capture engine
	logStats := func() {
		fl, pk, se := exp.Counters()
		extra := ""
		if captureLoss != nil {
			extra = ", " + captureLoss()
		}
		log.Printf("stats: packets %d (non-IP %d, IPv6 ignored %d, own export %d, queue drops %d), active flows %d, flows created %d, evicted %d, exported %d flows in %d packets, send errors %d, not forwarded %d%s",
			cnt.packets.Load(), cnt.nonIP.Load(), cnt.ipv6.Load(), cnt.self.Load(), cnt.chanDrops.Load(), table.Len(), table.Created, table.Evicted,
			fl, pk, se, cnt.notForwarded.Load(), extra)
	}

	if !live {
		// Offline replay: time is driven by packet timestamps.
		defer src.Close()
		var now, lastExpire time.Time
		for ctx.Err() == nil {
			p, err := src.Read()
			if err != nil {
				if isEOF(err) {
					break
				}
				return fmt.Errorf("read %s: %w", o.readFile, err)
			}
			if now.IsZero() {
				exp.SetBoot(p.TS)
				lastExpire = p.TS
			}
			if p.TS.After(now) {
				now = p.TS
			}
			if pi, ok := accept(dec, p); ok {
				export(table.Update(&pi), now)
			}
			if now.Sub(lastExpire) >= time.Second {
				export(table.Expire(now), now)
				lastExpire = now
			}
		}
		export(table.Flush(), now)
		logStats()
		return nil
	}

	// Live capture: a reader goroutine feeds the goroutine that owns the
	// table. With "auto" the capture is reopened when the default route moves
	// to another interface (e.g. a laptop switching from cable to Wi-Fi).
	pkts := make(chan PacketInfo, 65536)
	readErr := make(chan error, 2)
	type reader struct {
		src  PacketSource
		done chan struct{}
	}
	startReader := func(src PacketSource, dec *Decoder) *reader {
		r := &reader{src: src, done: make(chan struct{})}
		if lr, ok := src.(interface{ LossStats() string }); ok {
			captureLoss = lr.LossStats
		} else {
			captureLoss = nil
		}
		go func() {
			defer close(r.done)
			for {
				p, err := src.Read()
				if err != nil {
					if err != io.EOF {
						readErr <- err
					}
					return
				}
				if pi, ok := accept(dec, p); ok {
					select {
					case pkts <- pi:
					default:
						cnt.chanDrops.Add(1)
					}
				}
			}
		}()
		return r
	}
	stopReader := func(r *reader) {
		r.src.Stop()
		<-r.done
		r.src.Close()
	}
	cur := startReader(src, dec)
	ifIndexes := func(l []LiveInfo) []uint32 {
		out := make([]uint32, len(l))
		for i, x := range l {
			out[i] = x.IfIndex
		}
		return out
	}
	curIdx := ifIndexes(ifs)

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var statsC, routeC <-chan time.Time
	if c.StatsEvery > 0 {
		st := time.NewTicker(c.StatsEvery)
		defer st.Stop()
		statsC = st.C
	}
	// Re-check the interfaces periodically: "auto" follows the default route,
	// and interfaces that were missing at start (e.g. a USB adapter) are
	// added when they appear.
	rt := time.NewTicker(c.RouteCheck)
	defer rt.Stop()
	routeC = rt.C
	finish := func(err error) error {
		stopReader(cur)
		for done := false; !done; {
			select {
			case pi := <-pkts:
				export(table.Update(&pi), time.Now())
			default:
				done = true
			}
		}
		export(table.Flush(), time.Now())
		logStats()
		if err != nil {
			return fmt.Errorf("capture: %w", err)
		}
		log.Printf("stopped")
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return finish(nil)
		case err := <-readErr:
			// The interface failed (e.g. adapter disabled): stop so that the
			// service manager restarts us and the interfaces are reopened.
			return finish(err)
		case pi := <-pkts:
			export(table.Update(&pi), time.Now())
		case now := <-tick.C:
			export(table.Expire(now), now)
		case <-statsC:
			logStats()
		case <-routeC:
			if ff != nil {
				ff.setPrefixes(localPrefixes()) // addresses may change (DHCP, Wi-Fi)
			}
			want, err := wantedIfIndexesFn(c.Interfaces)
			if err != nil || sameSet(want, curIdx) {
				continue // nothing to capture right now (keep the last set) or unchanged
			}
			stopReader(cur)
			nsrc, nifs, nfilter, err := openLiveFn(c.Interfaces, c.IPv6, c.BPF)
			if err != nil {
				log.Printf("interfaces: %v - staying on the previous interfaces", err)
				if nsrc, nifs, nfilter, err = openLiveFn(ifaceNames(ifs), c.IPv6, c.BPF); err != nil {
					return finish(err)
				}
			} else {
				log.Printf("interfaces changed (default route or adapters): switching capture")
			}
			ndec, _ := NewDecoder(nsrc.LinkType())
			src, ifs, filter = nsrc, nifs, nfilter
			for _, i := range ifs {
				ifNames[i.IfIndex] = i.FriendlyName
			}
			cur, curIdx, defaultIf = startReader(src, ndec), ifIndexes(ifs), ifs[0].IfIndex
			logCapture(ifs, filter, c.AutoInterface())
		}
	}
}

// sameSet reports whether a and b contain the same interface indexes.
func sameSet(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[uint32]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

func logCapture(ifs []LiveInfo, filter string, auto bool) {
	for n, i := range ifs {
		note := ""
		if auto && n == 0 {
			note = " [auto: default route]"
		}
		log.Printf("capturing on %q (ifIndex %d)%s, addresses %v", i.FriendlyName, i.IfIndex, note, i.Addrs)
	}
	if strings.HasPrefix(filter, "ndis") {
		log.Printf("capture engine: %s", filter)
	} else {
		log.Printf("WinDivert filter: %s", filter)
	}
}

func ifaceNames(ifs []LiveInfo) []string {
	out := make([]string, len(ifs))
	for i, x := range ifs {
		out[i] = x.FriendlyName
	}
	return out
}
