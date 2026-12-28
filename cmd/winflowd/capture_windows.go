//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/windows"

	"winflowd/internal/winif"
)

// WinDivert 2.2 bindings (loaded at run time from WinDivert.dll next to the
// exe; no cgo). WinDivert64.sys must be in the same directory as the DLL.

const (
	wdLayerNetwork   = 0
	wdFlagSniff      = 0x0001
	wdFlagRecvOnly   = 0x0004
	wdParamQueueLen  = 0
	wdParamQueueTime = 1
	wdParamQueueSize = 2
	wdShutdownRecv   = 1
	wdMTUMax         = 40 + 0xFFFF
	wdOutboundBit    = 1 << 17 // WINDIVERT_ADDRESS bit field: Layer:8 Event:8 Sniffed:1 Outbound:1 ...
	wdQueueLengthMax = 16384
	wdQueueTimeMaxMS = 16000
	wdQueueSizeMaxB  = 33554432
)

// wdAddress mirrors WINDIVERT_ADDRESS (80 bytes).
type wdAddress struct {
	Timestamp int64
	Bits      uint32
	Reserved2 uint32
	IfIdx     uint32
	SubIfIdx  uint32
	_         [56]byte
}

var (
	wdOnce                                                 sync.Once
	wdErr                                                  error
	procOpen, procRecv, procShutdown, procClose, procParam *windows.LazyProc
	procCompile                                            *windows.LazyProc

	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	procQPC  = kernel32.NewProc("QueryPerformanceCounter")
	procQPF  = kernel32.NewProc("QueryPerformanceFrequency")
)

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func loadWinDivert() error {
	wdOnce.Do(func() {
		dir := exeDir()
		dll := filepath.Join(dir, "WinDivert.dll")
		for _, f := range []string{dll, filepath.Join(dir, "WinDivert64.sys")} {
			if _, err := os.Stat(f); err != nil {
				wdErr = fmt.Errorf("%s not found - WinDivert.dll and WinDivert64.sys must be next to winflowd.exe", f)
				return
			}
		}
		d := windows.NewLazyDLL(dll) // absolute path: no DLL search-order surprises
		if err := d.Load(); err != nil {
			wdErr = fmt.Errorf("load %s: %w", dll, err)
			return
		}
		procOpen = d.NewProc("WinDivertOpen")
		procRecv = d.NewProc("WinDivertRecv")
		procShutdown = d.NewProc("WinDivertShutdown")
		procClose = d.NewProc("WinDivertClose")
		procParam = d.NewProc("WinDivertSetParam")
		procCompile = d.NewProc("WinDivertHelperCompileFilter")
		for _, p := range []*windows.LazyProc{procOpen, procRecv, procShutdown, procClose, procParam, procCompile} {
			if err := p.Find(); err != nil {
				wdErr = fmt.Errorf("WinDivert.dll: %w", err)
				return
			}
		}
	})
	return wdErr
}

// checkFilter validates a WinDivert filter string and returns a readable error.
func checkFilter(filter string) error {
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return err
	}
	var errStr *byte
	var errPos uint32
	r, _, _ := procCompile.Call(uintptr(unsafe.Pointer(f)), wdLayerNetwork, 0, 0,
		uintptr(unsafe.Pointer(&errStr)), uintptr(unsafe.Pointer(&errPos)))
	if r != 0 {
		return nil
	}
	msg := "invalid filter"
	if errStr != nil {
		msg = windows.BytePtrToString(errStr)
	}
	return fmt.Errorf("WinDivert filter %q: %s (at position %d)", filter, msg, errPos)
}

func explainOpenError(err error) error {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err
	}
	switch errno {
	case windows.ERROR_ACCESS_DENIED:
		return fmt.Errorf("WinDivert: access denied - run as Administrator / as the service (%w)", err)
	case windows.ERROR_FILE_NOT_FOUND:
		return fmt.Errorf("WinDivert: driver file WinDivert64.sys not found next to WinDivert.dll (%w)", err)
	case windows.ERROR_INVALID_IMAGE_HASH:
		return fmt.Errorf("WinDivert: driver signature rejected by Windows (%w)", err)
	case windows.ERROR_DRIVER_BLOCKED:
		return fmt.Errorf("WinDivert: driver blocked - most likely by antivirus/EDR; allow WinDivert64.sys (SHA256 8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2) (%w)", err)
	case 1753: // EPT_S_NOT_REGISTERED
		return fmt.Errorf("WinDivert: the Base Filtering Engine (BFE) service is not running (%w)", err)
	case windows.ERROR_INVALID_PARAMETER:
		return fmt.Errorf("WinDivert: invalid filter or parameter (%w)", err)
	}
	return fmt.Errorf("WinDivert: %w", err)
}

// qpcClock converts WinDivert timestamps (QueryPerformanceCounter ticks) to wall time.
type qpcClock struct {
	freq      int64
	baseTicks int64
	baseTime  time.Time
}

func newQPCClock() *qpcClock {
	c := &qpcClock{}
	procQPF.Call(uintptr(unsafe.Pointer(&c.freq)))
	procQPC.Call(uintptr(unsafe.Pointer(&c.baseTicks)))
	c.baseTime = time.Now()
	return c
}

func (c *qpcClock) time(ticks int64) time.Time {
	if c.freq <= 0 || ticks == 0 {
		return time.Now()
	}
	d := ticks - c.baseTicks
	return c.baseTime.Add(time.Duration(float64(d) * float64(time.Second) / float64(c.freq)))
}

type divertSource struct {
	h      uintptr
	buf    []byte
	clock  *qpcClock
	stopMu sync.Mutex
	closed bool
}

func (s *divertSource) LinkType() layers.LinkType { return layers.LinkTypeRaw }

func (s *divertSource) Read() (Packet, error) {
	var n uint32
	var addr wdAddress
	r, _, err := procRecv.Call(s.h, uintptr(unsafe.Pointer(&s.buf[0])), uintptr(len(s.buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&addr)))
	if r == 0 {
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return Packet{}, io.EOF // handle was shut down
		}
		return Packet{}, fmt.Errorf("WinDivertRecv: %w", err)
	}
	p := Packet{Data: s.buf[:n], TS: s.clock.time(addr.Timestamp), IfIndex: addr.IfIdx}
	if addr.Bits&wdOutboundBit != 0 {
		p.Dir = 1
	}
	return p, nil
}

func (s *divertSource) Stop() {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if !s.closed {
		procShutdown.Call(s.h, wdShutdownRecv)
	}
}

func (s *divertSource) Close() {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if !s.closed {
		s.closed = true
		procClose.Call(s.h)
	}
}

// adapters returns the adapters offered for capture (connected ones and
// disconnected physical Ethernet / Wi-Fi), plus all non-loopback adapters for
// resolving names that are not in that list.
func adapters() ([]winif.Adapter, int, error) {
	all, err := winif.List()
	if err != nil {
		return nil, -1, err
	}
	var out []winif.Adapter
	for _, a := range all {
		if a.Selectable() {
			out = append(out, a)
		}
	}
	return out, winif.DefaultAdapter(out), nil
}

// localPrefixes returns the addresses with prefix length of all adapters
// (used to recognise directed broadcasts such as 192.168.1.255).
func localPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range allAdapters() {
		out = append(out, a.Prefixes...)
	}
	return out
}

func allAdapters() []winif.Adapter {
	all, _ := winif.List()
	var out []winif.Adapter
	for _, a := range all {
		if !a.Loopback {
			out = append(out, a)
		}
	}
	return out
}

func listInterfaces() error {
	list, def, err := adapters()
	if err != nil {
		return err
	}
	for i, a := range list {
		mark := ""
		if i == def {
			mark = "   <- default route"
		}
		var ips []string
		for _, ip := range a.IPs {
			ips = append(ips, ip.String())
		}
		state := "connected"
		if !a.Up || len(ips) == 0 {
			state = "disconnected"
		}
		fmt.Printf("%2d. %s%s\n    %s\n    ifIndex %d, %s, IP: %s\n", i+1, a.Name, mark, a.Description, a.IfIndex, state, strings.Join(ips, ", "))
	}
	// WinDivert files are only needed with "engine = windivert".
	if _, err := os.Stat(filepath.Join(exeDir(), "WinDivert.dll")); err == nil {
		if err := loadWinDivert(); err != nil {
			fmt.Println("\nWARNING:", err)
		}
	}
	return nil
}

// resolveInterfaces maps the configured interfaces to adapters. Interfaces
// that are disconnected are included (capture is by ifIndex, which does not
// change, so their traffic is seen as soon as they connect). Interfaces that
// do not exist at the moment are returned in missing; an error is returned
// only when nothing could be resolved.
func resolveInterfaces(specs []string) (ifs []LiveInfo, missing []string, err error) {
	list, def, err := adapters()
	if err != nil {
		return nil, nil, err
	}
	if len(specs) == 0 {
		specs = []string{"auto"}
	}
	noRoute := false
	seen := map[uint32]bool{}
	for _, spec := range specs {
		var a winif.Adapter
		var e error
		switch n, convErr := strconv.Atoi(spec); {
		case strings.EqualFold(spec, "auto"):
			if def < 0 {
				noRoute = true
				continue
			}
			a = list[def]
		case convErr == nil && strconv.Itoa(n) == spec:
			if n < 1 || n > len(list) {
				missing = append(missing, spec)
				continue
			}
			a = list[n-1]
		default:
			if a, e = winif.Find(list, spec); e != nil {
				if a, e = winif.Find(allAdapters(), spec); e != nil {
					missing = append(missing, spec)
					continue
				}
			}
		}
		if seen[a.IfIndex] {
			continue
		}
		seen[a.IfIndex] = true
		ifs = append(ifs, LiveInfo{FriendlyName: a.Name, Description: a.Description, IfIndex: a.IfIndex, Addrs: a.IPs})
	}
	if len(ifs) == 0 {
		if noRoute {
			return nil, missing, errNoDefaultRoute
		}
		return nil, missing, fmt.Errorf("%w: %s (see winflowd -list)", errIfaceUnavailable, strings.Join(missing, ", "))
	}
	return ifs, missing, nil
}

// wantedIfIndexes is the set of interfaces that should be captured right now.
func wantedIfIndexes(specs []string) ([]uint32, error) {
	ifs, _, err := resolveInterfaces(specs)
	if err != nil {
		return nil, err
	}
	out := make([]uint32, len(ifs))
	for i, x := range ifs {
		out[i] = x.IfIndex
	}
	return out, nil
}

// buildFilter restricts capture to the selected interfaces and IP versions.
func buildFilter(ifs []LiveInfo, ipv6 bool, user string) string {
	f := "ip"
	if ipv6 {
		f = "(ip or ipv6)"
	}
	f += " and !loopback"
	var idx []string
	for _, i := range ifs {
		idx = append(idx, fmt.Sprintf("ifIdx == %d", i.IfIndex))
	}
	if len(idx) > 0 {
		f += " and (" + strings.Join(idx, " or ") + ")"
	}
	if strings.TrimSpace(user) != "" {
		f += " and (" + user + ")"
	}
	return f
}

// openLive opens one WinDivert sniffing handle for all selected interfaces.
func openLive(specs []string, ipv6 bool, userFilter string) (PacketSource, []LiveInfo, string, error) {
	ifs, missing, err := resolveInterfaces(specs)
	if err != nil {
		return nil, nil, "", err
	}
	for _, m := range missing {
		log.Printf("interface %q is not present now; capturing on the others and checking again periodically", m)
	}
	if captureEngine == "ndis" {
		src, err := openNDIS(ifs, ipv6)
		desc := "ndis (Windows packet capture) on ifIndex"
		for _, i := range ifs {
			desc += fmt.Sprintf(" %d", i.IfIndex)
		}
		return src, ifs, desc, err
	}
	if err := loadWinDivert(); err != nil {
		return nil, ifs, "", err
	}
	filter := buildFilter(ifs, ipv6, userFilter)
	if err := checkFilter(filter); err != nil {
		return nil, ifs, filter, err
	}
	fp, _ := windows.BytePtrFromString(filter)
	h, _, err := procOpen.Call(uintptr(unsafe.Pointer(fp)), wdLayerNetwork, 0, wdFlagSniff|wdFlagRecvOnly)
	if h == uintptr(windows.InvalidHandle) {
		return nil, ifs, filter, explainOpenError(err)
	}
	procParam.Call(h, wdParamQueueLen, wdQueueLengthMax)
	procParam.Call(h, wdParamQueueTime, wdQueueTimeMaxMS)
	procParam.Call(h, wdParamQueueSize, wdQueueSizeMaxB)
	return &divertSource{h: h, buf: make([]byte, wdMTUMax), clock: newQPCClock()}, ifs, filter, nil
}
