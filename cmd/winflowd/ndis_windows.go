//go:build windows

package main

// Packet capture with the capture filter that is part of Windows (NdisCap,
// the one "netsh trace capture=yes" and pktmon use), read through a real-time
// ETW session from the Microsoft-Windows-NDIS-PacketCapture provider.
// No third-party driver is needed, so security products that block WinDivert
// as a "vulnerable driver" do not block this.
//
// Only the packet headers are kept (NetFlow needs nothing else): they are
// copied into a preallocated ring together with the packet's real length,
// so nothing is allocated per packet even at high packet rates.

import (
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ndisSessionName = "winflowd-ndis"

var ndisProvider = windows.GUID{Data1: 0x2ED6006E, Data2: 0x4729, Data3: 0x4609,
	Data4: [8]byte{0xB4, 0x23, 0x3E, 0xE7, 0xBC, 0xD6, 0x78, 0xEF}}

const (
	ndisEvPacketFragment = 1001

	kwMedia80211  = 0x10000
	kwMediaWWAN   = 0x200 // raw IP (mobile broadband)
	kwPacketStart = 0x40000000
	kwPacketEnd   = 0x80000000
	kwSend        = 0x100000000
	kwReceive     = 0x200000000

	// Headers kept per packet: Ethernet + VLAN + IPv4/IPv6 with options or
	// extension headers + TCP with options.
	ndisHdrMax   = 192
	ndisQueueLen = 65536

	etwRealTime    = 0x00000100
	etwTracedGUID  = 0x00020000
	etwStop        = 1
	etwQuery       = 0
	etwEnable      = 1
	traceVerbose   = 5
	procRealTime   = 0x00000100
	procEventRec   = 0x10000000
	invalidProcTrc = ^uint64(0)
)

// ---- ETW structures (x64 layouts) ----

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type traceProps struct {
	p    eventTraceProperties
	name [1024]uint16
}

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	GUID           windows.GUID
	ProcessorTime  uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           [172]byte
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName         uintptr
	LoggerName          uintptr
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

type eventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	ID            uint16
	Version       uint8
	Channel       uint8
	Level         uint8
	Opcode        uint8
	Task          uint16
	Keyword       uint64
	ProcessorTime uint64
	ActivityID    windows.GUID
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

// Compile-time checks of the Windows x64 structure sizes.
var (
	_ = [1]int{}[unsafe.Sizeof(eventTraceProperties{})-120]
	_ = [1]int{}[unsafe.Sizeof(eventTraceLogfile{})-448]
	_ = [1]int{}[unsafe.Sizeof(eventRecord{})-112]
	_ = [1]int{}[unsafe.Offsetof(eventTraceLogfile{}.EventRecordCallback)-424]
	_ = [1]int{}[unsafe.Offsetof(eventHeader{}.Keyword)-48]
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procCloseTrace     = advapi32.NewProc("CloseTrace")

	ndisCallbackOnce sync.Once
	ndisCallback     uintptr
	ndisSources      sync.Map // context id -> *ndisSource
	ndisNextID       atomic.Uintptr
)

func newTraceProps(name string) *traceProps {
	tp := &traceProps{}
	tp.p.Wnode.BufferSize = uint32(unsafe.Sizeof(*tp))
	tp.p.Wnode.Flags = etwTracedGUID
	tp.p.Wnode.ClientContext = 2 // system time stamps (FILETIME)
	tp.p.BufferSize = 1024       // KB per buffer
	tp.p.MinimumBuffers = 16
	tp.p.MaximumBuffers = 128
	tp.p.FlushTimer = 1
	tp.p.LogFileMode = etwRealTime
	tp.p.LoggerNameOffset = uint32(unsafe.Offsetof(tp.name))
	n, _ := windows.UTF16FromString(name)
	copy(tp.name[:], n)
	return tp
}

func controlTraceSession(name string, code uintptr) (*traceProps, error) {
	tp := newTraceProps(name)
	np, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(&tp.p)), code)
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return tp, nil
}

// ensureNdisCap starts the Windows NDIS capture filter driver if needed.
func ensureNdisCap() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService("NdisCap")
	if err != nil {
		return fmt.Errorf("NdisCap (Windows packet capture filter) not found: %w", err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("starting NdisCap: %w", err)
	}
	for i := 0; i < 50; i++ {
		if st, err = s.Query(); err == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("NdisCap did not start")
}

type ndisSource struct {
	id     uintptr
	want   map[uint32]bool
	raw    map[uint32]bool   // adapters that carry IP packets without an Ethernet header (VPN tunnels)
	names  map[uint32]string // selected interfaces, for diagnostics
	ipv6   bool
	ch     chan Packet
	handle uint64 // consumer handle
	done   chan struct{}
	once   sync.Once

	// Ring of header slots. A slot is reused only after ndisQueueLen+1 later
	// packets, i.e. after the reader has finished with it.
	ring []byte
	next int

	// Packet being assembled (callbacks run on one thread).
	hdr    [ndisHdrMax]byte
	hlen   int
	wire   uint32
	active bool
	curIf  uint32
	curDir int8
	curTS  time.Time

	dropped atomic.Uint64
	ok      atomic.Uint64
	seenMu  sync.Mutex
	seen    map[uint32]uint64 // ifIndex -> packets (diagnostics, first 30 s)
	got     map[uint32]uint64 // selected ifIndex -> packets kept (diagnostics)
	seenOn  atomic.Bool
}

func (s *ndisSource) LinkType() layers.LinkType { return layers.LinkTypeEthernet }

func (s *ndisSource) Read() (Packet, error) {
	p, ok := <-s.ch
	if !ok {
		return Packet{}, io.EOF
	}
	return p, nil
}

// LossStats is added to the "stats:" log line: packets winflowd could not
// queue, and events Windows could not deliver to winflowd.
func (s *ndisSource) LossStats() string {
	lost, bufs := uint32(0), uint32(0)
	if tp, err := controlTraceSession(ndisSessionName, etwQuery); err == nil {
		lost, bufs = tp.p.EventsLost, tp.p.RealTimeBuffersLost
	}
	return fmt.Sprintf("ndis queue drops %d, etw events lost %d, etw buffers lost %d", s.dropped.Load(), lost, bufs)
}

func (s *ndisSource) Stop() {
	s.once.Do(func() {
		if tp, err := controlTraceSession(ndisSessionName, etwStop); err == nil && (tp.p.EventsLost > 0 || tp.p.RealTimeBuffersLost > 0) {
			log.Printf("ndis capture: ETW events lost %d, real-time buffers lost %d", tp.p.EventsLost, tp.p.RealTimeBuffersLost)
		}
		procCloseTrace.Call(uintptr(s.handle))
	})
}

func (s *ndisSource) Close() {
	s.Stop()
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
	}
	ndisSources.Delete(s.id)
	if d := s.dropped.Load(); d > 0 {
		log.Printf("ndis capture: %d packets dropped (queue full)", d)
	}
}

func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Now()
	}
	return time.Unix(0, (ft-116444736000000000)*100)
}

func ndisEventCallback(rec *eventRecord) uintptr {
	if rec.EventHeader.ID != ndisEvPacketFragment || rec.EventHeader.ProviderID != ndisProvider {
		return 0
	}
	v, ok := ndisSources.Load(rec.UserContext)
	if !ok {
		return 0
	}
	v.(*ndisSource).event(rec)
	return 0
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func (s *ndisSource) event(rec *eventRecord) {
	n := int(rec.UserDataLength)
	if n < 12 || rec.UserData == nil {
		return
	}
	ud := unsafe.Slice((*byte)(rec.UserData), n)
	ifIdx, lower, size := le32(ud[0:]), le32(ud[4:]), int(le32(ud[8:]))
	if size > n-12 {
		size = n - 12
	}
	frag := ud[12 : 12+size]
	kw := rec.EventHeader.Keyword
	if kw&kwMedia80211 != 0 {
		return // raw 802.11 (monitor mode): not used
	}

	if s.seenOn.Load() {
		s.seenMu.Lock()
		s.seen[ifIdx]++
		s.seenMu.Unlock()
	}
	if !s.want[ifIdx] {
		if !s.want[lower] {
			s.active = false
			return
		}
		ifIdx = lower
	}

	start, end := kw&kwPacketStart != 0, kw&kwPacketEnd != 0
	complete := end || !start // a single-event packet may carry neither flag
	if start || !s.active {
		s.hlen, s.wire = 0, 0
		s.active, s.curIf, s.curTS = true, ifIdx, filetimeToTime(rec.EventHeader.TimeStamp)
		s.curDir = -1
		if kw&kwSend != 0 {
			s.curDir = 1
		} else if kw&kwReceive != 0 {
			s.curDir = 0
		}
	}
	s.hlen += copy(s.hdr[s.hlen:], frag) // headers only; the rest is counted
	s.wire += uint32(len(frag))
	if !complete {
		return // more fragments of this packet follow
	}
	s.active = false
	h, wire := s.hdr[:s.hlen], s.wire
	slot := s.ring[s.next*ndisHdrMax : s.next*ndisHdrMax+ndisHdrMax]
	var m int
	switch {
	case !s.raw[s.curIf] && kw&kwMediaWWAN == 0 && s.isIP(h):
		m = copy(slot, h)
	case looksRawIP(h, wire) && (s.raw[s.curIf] || kw&kwMediaWWAN != 0 || !isEthernetType(h)):
		// IP packet without an Ethernet header: add one for the decoder.
		clear(slot[:14])
		slot[12], slot[13] = 0x08, 0x00
		if h[0]>>4 == 6 {
			if !s.ipv6 {
				return
			}
			slot[12], slot[13] = 0x86, 0xDD
		}
		m = 14 + copy(slot[14:], h)
		wire += 14
	default:
		return
	}
	if s.seenOn.Load() {
		s.seenMu.Lock()
		s.got[s.curIf]++
		s.seenMu.Unlock()
	}
	select {
	case s.ch <- Packet{Data: slot[:m], Len: wire, TS: s.curTS, IfIndex: s.curIf, Dir: s.curDir}:
		s.ok.Add(1)
		if s.next++; s.next == ndisQueueLen+2 {
			s.next = 0
		}
	default:
		s.dropped.Add(1)
	}
}

// isIP keeps IPv4 (and IPv6 if enabled) frames, also behind one VLAN tag.
func (s *ndisSource) isIP(f []byte) bool {
	if len(f) < 14 {
		return false
	}
	et := uint16(f[12])<<8 | uint16(f[13])
	if et == 0x8100 && len(f) >= 18 {
		et = uint16(f[16])<<8 | uint16(f[17])
	}
	return et == 0x0800 || (s.ipv6 && et == 0x86DD)
}

// diagnostics logs once which interfaces delivered packets, to help when
// nothing is captured on the selected interface.
func (s *ndisSource) diagnostics() {
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case <-s.done:
		return
	case <-t.C:
	}
	s.seenMu.Lock()
	var idx []int
	for k := range s.seen {
		idx = append(idx, int(k))
	}
	s.seenMu.Unlock()
	sort.Ints(idx)
	if s.ok.Load() == 0 {
		if len(idx) == 0 {
			log.Printf("ndis capture: no packets at all from the Windows capture filter in 30 s - is there traffic? (check 'netsh trace start capture=yes' works on this computer)")
		} else {
			log.Printf("ndis capture: no packets on the selected interface(s) in 30 s; packets were seen on ifIndex %v", idx)
		}
	} else {
		s.seenMu.Lock()
		for i, name := range s.names {
			if s.got[i] == 0 {
				log.Printf("ndis capture: no packets on %q (ifIndex %d) in 30 s. If it had traffic, the Windows "+
					"capture may not support this adapter type (e.g. some VPN or tunnel adapters); engine = windivert "+
					"captures them at the IP layer", name, i)
			}
		}
		s.seenMu.Unlock()
		if verboseLog {
			log.Printf("ndis capture: first 30 s ok, %d packets; ifIndex seen %v", s.ok.Load(), idx)
		}
	}
}

func openNDIS(ifs []LiveInfo, ipv6 bool) (PacketSource, error) {
	if err := ensureNdisCap(); err != nil {
		return nil, err
	}
	ndisCallbackOnce.Do(func() { ndisCallback = syscall.NewCallback(ndisEventCallback) })

	controlTraceSession(ndisSessionName, etwStop) // leftover from a crash
	tp := newTraceProps(ndisSessionName)
	np, _ := windows.UTF16PtrFromString(ndisSessionName)
	var session uint64
	if r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(&tp.p))); r != 0 {
		return nil, fmt.Errorf("StartTrace: %w", syscall.Errno(r))
	}
	r, _, _ := procEnableTraceEx2.Call(uintptr(session), uintptr(unsafe.Pointer(&ndisProvider)),
		etwEnable, traceVerbose, uintptr(^uint64(0)), 0, 0, 0)
	if r != 0 {
		controlTraceSession(ndisSessionName, etwStop)
		return nil, fmt.Errorf("enabling Microsoft-Windows-NDIS-PacketCapture: %w", syscall.Errno(r))
	}

	s := &ndisSource{
		id: ndisNextID.Add(1), want: map[uint32]bool{}, ipv6: ipv6,
		ch: make(chan Packet, ndisQueueLen), done: make(chan struct{}),
		ring: make([]byte, (ndisQueueLen+2)*ndisHdrMax),
		seen: map[uint32]uint64{}, got: map[uint32]uint64{},
		raw: map[uint32]bool{}, names: map[uint32]string{},
	}
	types := map[uint32]uint32{}
	for _, a := range allAdapters() {
		types[a.IfIndex] = a.Type
	}
	for _, i := range ifs {
		s.want[i.IfIndex] = true
		s.names[i.IfIndex] = i.FriendlyName
		// Ethernet (6) and Wi-Fi (71) frames have an Ethernet header at this
		// layer; tunnels (WireGuard, other VPNs) and mobile broadband do not.
		if t, ok := types[i.IfIndex]; ok && t != 6 && t != 71 {
			s.raw[i.IfIndex] = true
		}
	}
	s.seenOn.Store(true)
	ndisSources.Store(s.id, s)

	lf := &eventTraceLogfile{
		LoggerName:          uintptr(unsafe.Pointer(np)),
		ProcessTraceMode:    procRealTime | procEventRec,
		EventRecordCallback: ndisCallback,
		Context:             s.id,
	}
	h, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(h) == invalidProcTrc {
		ndisSources.Delete(s.id)
		controlTraceSession(ndisSessionName, etwStop)
		return nil, fmt.Errorf("OpenTrace: %v", err)
	}
	s.handle = uint64(h)
	go func() {
		defer close(s.done)
		defer close(s.ch)
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&s.handle)), 1, 0, 0)
		if r != 0 && r != uintptr(windows.ERROR_CANCELLED) {
			log.Printf("ndis capture: ProcessTrace ended: %v", syscall.Errno(r))
		}
	}()
	go s.diagnostics()
	// Stop counting per-interface packets after the diagnostics window.
	time.AfterFunc(35*time.Second, func() { s.seenOn.Store(false) })
	return s, nil
}
