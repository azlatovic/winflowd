package main

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"winflowd/internal/config"
)

// fakeSource emits one UDP packet every 20 ms on a fixed interface until stopped.
type fakeSource struct {
	ifIndex uint32
	sport   uint16
	stop    chan struct{}
	once    sync.Once
}

func udpPacket(src, dst string, sport, dport uint16) []byte {
	b := make([]byte, 20+8+32)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8], b[9] = 64, 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], 40)
	return b
}

func (f *fakeSource) Read() (Packet, error) {
	select {
	case <-f.stop:
		return Packet{}, io.EOF
	case <-time.After(20 * time.Millisecond):
	}
	return Packet{Data: udpPacket("10.0.0.2", "10.9.9.9", f.sport, 53), TS: time.Now(), IfIndex: f.ifIndex, Dir: 1}, nil
}
func (f *fakeSource) LinkType() layers.LinkType { return layers.LinkTypeRaw }
func (f *fakeSource) Stop()                     { f.once.Do(func() { close(f.stop) }) }
func (f *fakeSource) Close()                    {}

func TestAutoInterfaceFollowsDefaultRoute(t *testing.T) {
	var route atomic.Uint32 // current default-route ifIndex; 0 = no network
	var opened []uint32
	var mu sync.Mutex
	openLiveFn = func(specs []string, ipv6 bool, filter string) (PacketSource, []LiveInfo, string, error) {
		idx := route.Load()
		if idx == 0 {
			return nil, nil, "", errNoDefaultRoute
		}
		mu.Lock()
		opened = append(opened, idx)
		mu.Unlock()
		name := map[uint32]string{11: "Ethernet", 22: "Wi-Fi"}[idx]
		return &fakeSource{ifIndex: idx, sport: uint16(1000 + idx), stop: make(chan struct{})},
			[]LiveInfo{{FriendlyName: name, IfIndex: idx}}, "ip", nil
	}
	wantedIfIndexesFn = func([]string) ([]uint32, error) {
		idx := route.Load()
		if idx == 0 {
			return nil, errNoDefaultRoute
		}
		return []uint32{idx}, nil
	}
	defer func() { openLiveFn, wantedIfIndexesFn = openLive, wantedIfIndexes }()

	dir := t.TempDir()
	c := config.Default()
	c.Server, c.Port = "127.0.0.1", 9
	c.Interfaces = []string{"auto"}
	c.RouteCheck = time.Second
	c.DataDir, c.LogDir, c.StoreFlows = dir, "", true
	c.Inactive = 300 * time.Millisecond
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, &c, options{}) }()

	time.Sleep(1500 * time.Millisecond) // no network at start: must wait, not fail
	route.Store(11)                     // cable plugged in
	time.Sleep(2500 * time.Millisecond)
	route.Store(22) // moved to Wi-Fi
	time.Sleep(2500 * time.Millisecond)
	route.Store(0) // network lost: keep the last interface
	time.Sleep(1500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 2 || opened[0] != 11 || opened[1] != 22 {
		t.Fatalf("capture opened on %v, want [11 22]", opened)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "flows-*.csv"))
	var all string
	for _, f := range files {
		b, _ := os.ReadFile(f)
		all += string(b)
	}
	if !strings.Contains(all, ",Ethernet,11,out,4,UDP,10.0.0.2,1011,") || !strings.Contains(all, ",Wi-Fi,22,out,4,UDP,10.0.0.2,1022,") {
		t.Fatalf("expected flows on both interfaces, got:\n%s", all)
	}
}
