package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"time"
)

// Packet is one captured packet plus what the capture layer knows about it.
type Packet struct {
	Data    []byte // only valid until the next Read
	TS      time.Time
	IfIndex uint32 // 0 = unknown
	Dir     int8   // 0 = inbound, 1 = outbound, -1 = unknown
	Len     uint32 // length on the wire when Data holds only the headers (0 = len(Data))
}

// PacketSource is implemented by live capture (WinDivert) and file readers.
type PacketSource interface {
	Read() (Packet, error)
	LinkType() layers.LinkType
	Stop()  // makes a blocked Read return io.EOF (safe from another goroutine)
	Close() // releases resources (after Read has returned)
}

// LiveInfo describes an interface selected for live capture.
type LiveInfo struct {
	FriendlyName string // e.g. "Ethernet"
	Description  string
	IfIndex      uint32
	Addrs        []netip.Addr
}

func addrFromIP(ip []byte) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}

type fileSource struct {
	f  *os.File
	rd interface {
		ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	}
	lt layers.LinkType
}

func (s *fileSource) Read() (Packet, error) {
	d, ci, err := s.rd.ReadPacketData()
	return Packet{Data: d, TS: ci.Timestamp, Dir: -1}, err
}
func (s *fileSource) LinkType() layers.LinkType { return s.lt }
func (s *fileSource) Stop()                     {}
func (s *fileSource) Close()                    { s.f.Close() }

// openFile opens a .pcap or .pcapng file (format detected from the magic number).
func openFile(path string) (PacketSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(f, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s := &fileSource{f: f}
	if magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a {
		r, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			f.Close()
			return nil, err
		}
		s.rd, s.lt = r, r.LinkType()
	} else {
		r, err := pcapgo.NewReader(br)
		if err != nil {
			f.Close()
			return nil, err
		}
		s.rd, s.lt = r, r.LinkType()
	}
	return s, nil
}

// errNoDefaultRoute means there is currently no default route (no network).
var errNoDefaultRoute = errors.New("no default route (network not connected?)")

// errIfaceUnavailable means a configured interface is not present or not up
// (yet) - e.g. right after boot, or a disabled / unplugged adapter.
var errIfaceUnavailable = errors.New("interface not available")

func isEOF(err error) bool { return err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) }
