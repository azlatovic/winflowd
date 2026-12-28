//go:build windows

// winflowd-setup installs, updates and uninstalls winflowd. Without
// arguments it shows a GUI; with a command it works on the command line.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"winflowd/internal/cliargs"
	"winflowd/internal/config"
	"winflowd/internal/svcinst"
	"winflowd/internal/winif"
)

var version = "dev" // set at build time: -ldflags "-X main.version=..."

var (
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole           = kernel32.NewProc("FreeConsole")
)

// ownsConsole reports whether the console window was created just for us
// (double-click, UAC elevation) rather than inherited from cmd/PowerShell.
func ownsConsole() bool {
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 4)
	return n == 1
}

func usage() {
	fmt.Printf(`winflowd-setup %s - installer for the winflowd NetFlow exporter

Without arguments the graphical installer is shown.
Options can be written Windows-style (/server x, /port:2055, /SILENT)
or Unix-style (-server x, -port=2055, -silent); names are case-insensitive.

Commands:
  winflowd-setup install /server <IP|FQDN> [options]   install or update
      /server         NetFlow collector (IP address or FQDN)     (required for a new install)
      /port           UDP port                                   (default 2055, IPFIX 4739)
      /protocol       netflow9 | ipfix | netflow5                (default netflow9)
      /source-name    name of this source                        (default: computer name)
      /source-id      Source ID / Observation Domain ID, 0-4294967295 (default 1)
                      netflow9/ipfix: packet header + every record; netflow5: Engine ID 0-255
      /interface      primary interface: auto, name, IP or number from "interfaces"
                      auto = follow the default route while running (laptops)
                      (default: the interface of the current default route)
      /extra          additional interfaces, comma-separated
      /startup        service startup type: auto (default), delayed or manual
                      (manual = does not start with Windows); /delayed-start = /startup delayed
      /no-start       do not start the service now
      /engine         capture engine: ndis (default; built into Windows, works with
                      security software that blocks WinDivert) or windivert
      /forward-filter don't send broadcast/multicast received from other computers
                      to the collector (still stored locally; DHCP is always sent).
                      Default on for new installations; /no-forward-filter turns it off.
                      An update keeps the current setting
      /quiet          no pause at the end (output is still printed)
      /silent         no output at all; result goes to the exit code and to
                      %%ProgramData%%\winflowd\logs\setup.log
  winflowd-setup uninstall [/purge] [/quiet | /silent]  uninstall, also partial installations
      /purge          also delete locally stored data and logs
  winflowd-setup interfaces                             list network interfaces
  winflowd-setup version
  winflowd-setup /?                                     this help

Exit codes: 0 = success (warnings are printed / logged), 1 = error, 2 = invalid arguments.

Example:
  winflowd-setup install /server graylog.example.local /interface auto /silent
`, version)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || (len(args) == 1 && strings.EqualFold(strings.TrimLeft(args[0], "-/"), "gui")) {
		if ownsConsole() {
			procFreeConsole.Call()
		}
		runGUI(false)
		return
	}
	cmd := strings.ToLower(strings.TrimLeft(args[0], "-/"))
	rest := cliargs.Normalize(args[1:], setupOptions())
	pause := ownsConsole()
	if hasFlag(rest, "silent") {
		pause = false
		goSilent(cmd)
	}
	code := 0
	switch cmd {
	case "install":
		code = cliInstall(rest, &pause)
	case "uninstall":
		for _, a := range rest {
			if strings.TrimLeft(a, "-/") == "gui" {
				if ownsConsole() {
					procFreeConsole.Call()
				}
				runGUI(true)
				return
			}
		}
		code = cliUninstall(rest, &pause)
	case "interfaces", "list":
		code = cliInterfaces()
	case "version":
		fmt.Println("winflowd-setup", version)
	case "help", "h", "?":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", args[0])
		usage()
		code = 2
	}
	if pause {
		fmt.Print("\nPress Enter to exit...")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func usableAdapters() ([]winif.Adapter, int) {
	all, _ := winif.List()
	var out []winif.Adapter
	for _, a := range all {
		if a.Selectable() {
			out = append(out, a)
		}
	}
	return out, winif.DefaultAdapter(out)
}

func cliInterfaces() int {
	list, def := usableAdapters()
	if len(list) == 0 {
		fmt.Println("No network interfaces found.")
		return 1
	}
	for i, a := range list {
		mark := ""
		if i == def {
			mark = "   <- default route"
		}
		fmt.Printf("%2d. %s%s\n", i+1, a.Label(), mark)
	}
	return 0
}

// pickAdapter resolves a CLI interface argument to an adapter's friendly name.
func pickAdapter(list []winif.Adapter, spec string) (string, error) {
	var n int
	if _, err := fmt.Sscanf(spec, "%d", &n); err == nil && fmt.Sprint(n) == spec {
		if n < 1 || n > len(list) {
			return "", fmt.Errorf("interface number %d does not exist (see: winflowd-setup interfaces)", n)
		}
		return list[n-1].Name, nil
	}
	a, err := winif.Find(list, spec)
	if err != nil {
		return "", fmt.Errorf("interface %q: %v (see: winflowd-setup interfaces)", spec, err)
	}
	return a.Name, nil
}

func cliInstall(args []string, pause *bool) int {
	ex := detectExisting()
	c := ex.Config
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	server := fs.String("server", c.Server, "")
	port := fs.Int("port", c.Port, "")
	proto := fs.String("protocol", c.Protocol, "")
	source := fs.String("source-name", c.SourceName, "")
	sourceID := fs.Uint64("source-id", uint64(c.SourceID), "")
	iface := fs.String("interface", "", "")
	extra := fs.String("extra", "", "")
	noStart := fs.Bool("no-start", false, "")
	delayed := fs.Bool("delayed-start", false, "")
	startup := fs.String("startup", ex.StartType, "")
	engine := fs.String("engine", "", "")
	fwd := fs.Bool("forward-filter", false, "")
	noFwd := fs.Bool("no-forward-filter", false, "")
	quiet := fs.Bool("quiet", false, "")
	fs.Bool("silent", false, "")
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *quiet {
		*pause = false
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}

	list, def := usableAdapters()
	o := Options{
		SourceName:    strings.TrimSpace(*source),
		Server:        strings.TrimSpace(*server),
		Port:          *port,
		StartService:  !*noStart,
		ForwardFilter: (c.ForwardFilter || *fwd) && !*noFwd,
	}
	o.Engine = c.Engine
	switch e := strings.ToLower(strings.TrimSpace(*engine)); e {
	case "":
	case "ndis", "windivert":
		o.Engine = e
	default:
		return fail(fmt.Errorf("/engine must be ndis or windivert"))
	}
	if o.Engine == "" {
		o.Engine = "ndis"
	}
	if *fwd && *noFwd {
		return fail(fmt.Errorf("/forward-filter and /no-forward-filter cannot be used together"))
	}

	var err error
	if o.Protocol, err = config.NormalizeProtocol(*proto); err != nil {
		return fail(err)
	}
	if o.Startup, err = svcinst.NormalizeStartType(*startup); err != nil {
		return fail(err)
	}
	if *delayed {
		o.Startup = svcinst.StartDelayed
	}
	portGiven := false
	fs.Visit(func(f *flag.Flag) { portGiven = portGiven || f.Name == "port" })
	if !portGiven && (!ex.HasConfig || o.Port == config.DefaultPort || o.Port == config.DefaultIPFIXPort) {
		o.Port = config.DefaultPortFor(o.Protocol) // 2055 for NetFlow, 4739 for IPFIX
	}
	if o.Server == "" {
		return fail(fmt.Errorf("missing -server <IP address or FQDN of the NetFlow collector>"))
	}
	if !config.ValidHost(o.Server) {
		return fail(fmt.Errorf("-server %q is not a valid IP address or FQDN", o.Server))
	}
	if o.Port < 1 || o.Port > 65535 {
		return fail(fmt.Errorf("-port must be between 1 and 65535"))
	}
	if o.SourceName == "" {
		o.SourceName = config.Hostname()
	}
	if *sourceID > 0xFFFFFFFF {
		return fail(fmt.Errorf("/source-id must be between 0 and 4294967295"))
	}
	if o.Protocol == "netflow5" && *sourceID > 255 {
		return fail(fmt.Errorf("/source-id must be between 0 and 255 for netflow5 (Engine ID)"))
	}
	o.SourceID = uint32(*sourceID)

	switch {
	case strings.EqualFold(*iface, "auto"):
		o.Interface = "auto"
	case *iface != "":
		if o.Interface, err = pickAdapter(list, *iface); err != nil {
			return fail(err)
		}
	case ex.HasConfig && len(ex.Config.Interfaces) > 0 && *extra == "":
		o.Interface, o.Extra = ex.Config.Interfaces[0], ex.Config.Interfaces[1:]
	case def >= 0:
		o.Interface = list[def].Name
	default:
		return fail(fmt.Errorf("cannot determine the default-route interface; use -interface"))
	}
	for _, e := range config.SplitList(*extra) {
		name, err := pickAdapter(list, e)
		if err != nil {
			return fail(err)
		}
		if !strings.EqualFold(name, o.Interface) {
			o.Extra = append(o.Extra, name)
		}
	}

	fmt.Printf("winflowd %s - setup\n", version)
	fmt.Printf("  %s\n  Source name : %s\n  Source ID   : %d\n  Interfaces  : %s\n  Collector   : %s:%d (%s)\n  Startup     : %s\n  Capture     : %s\n  Fwd filter  : %s\n  Folder      : %s\n  Data/logs   : %s\n\n",
		ex.Status(),
		o.SourceName, o.SourceID, strings.Join(append([]string{o.Interface}, o.Extra...), ", "),
		o.Server, o.Port, o.Protocol, svcinst.StartTypeName(o.Startup), engineLabel(o.Engine), onOff(o.ForwardFilter), ex.Paths.InstallDir, ex.Paths.DataRoot)
	warnings, err := Install(o, func(s string) { fmt.Println("  " + s) })
	for _, w := range warnings {
		fmt.Println("WARNING:", w)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func cliUninstall(args []string, pause *bool) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "")
	quiet := fs.Bool("quiet", false, "")
	fs.Bool("silent", false, "")
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *quiet {
		*pause = false
	}
	ex := detectExisting()
	if !ex.AnyTrace() {
		fmt.Println("winflowd is not installed; nothing to remove.")
		return 0
	}
	fmt.Println(ex.Status())
	if !ex.Installed() && !ex.HasDriver && ex.HasData && !*purge {
		fmt.Printf("Only data and logs remain in %s; use /purge to delete them.\n", ex.Paths.DataRoot)
		return 0
	}
	if err := Uninstall(*purge, func(s string) { fmt.Println("  " + s) }); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	return 0
}

// setupOptions lists the command-line options so that Windows-style
// "/server x", "/port:2055" and "/SILENT" work as well as "-server x".
func setupOptions() []string {
	k := []string{"server", "port", "protocol", "source-name", "source-id", "interface", "extra", "startup", "engine", "help", "h"}
	for _, b := range []string{"no-start", "delayed-start", "forward-filter", "no-forward-filter", "quiet", "silent", "purge", "gui"} {
		k = append(k, cliargs.Bool(b)...)
	}
	return k
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if strings.EqualFold(strings.TrimLeft(a, "-/"), name) {
			return true
		}
	}
	return false
}

// goSilent hides the console window (if it was created just for us) and
// sends all further output to %ProgramData%\winflowd\logs\setup.log.
func goSilent(cmd string) {
	if ownsConsole() {
		procFreeConsole.Call()
	}
	out, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	logDir := filepath.Join(defaultPaths().DataRoot, "logs")
	if os.MkdirAll(logDir, 0o755) == nil {
		if f, e := os.OpenFile(filepath.Join(logDir, "setup.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); e == nil {
			out, err = f, nil
		}
	}
	if err != nil {
		return
	}
	os.Stdout, os.Stderr = out, out
	fmt.Printf("\r\n===== %s winflowd-setup %s %s %s\r\n", time.Now().Format("2006-01-02 15:04:05"), version, cmd,
		strings.Join(os.Args[2:], " "))
}

func onOff(b bool) string {
	if b {
		return "on (broadcast/multicast from other computers stored locally only)"
	}
	return "off"
}

func engineLabel(e string) string {
	if e == "windivert" {
		return "WinDivert driver"
	}
	return "Windows built-in (NDIS)"
}
