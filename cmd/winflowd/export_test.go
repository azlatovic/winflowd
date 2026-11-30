package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func testFlows() []*Flow {
	t0 := time.Unix(1764330000, 0)
	var fl []*Flow
	for i := 0; i < 100; i++ {
		src := netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i % 250)})
		if i%2 == 1 {
			src = netip.MustParseAddr("2001:db8::1")
		}
		dst := netip.MustParseAddr("192.0.2.1")
		if src.Is6() {
			dst = netip.MustParseAddr("2001:db8::2")
		}
		fl = append(fl, &Flow{Key: FlowKey{Src: src, Dst: dst, SrcPort: uint16(1000 + i), DstPort: 443, Proto: 6, IfIndex: 7},
			Packets: uint64(i + 1), Bytes: uint64(100 * (i + 1)), First: t0, Last: t0.Add(time.Second), TCPFlags: 0x12, Direction: 1})
	}
	return fl
}

func listen(t *testing.T) (*net.UDPConn, net.Conn) {
	t.Helper()
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp4", nil, l.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	l.SetReadBuffer(4 << 20)
	return l, c
}

func readAll(l *net.UDPConn) [][]byte {
	var out [][]byte
	for {
		l.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b := make([]byte, 65535)
		n, err := l.Read(b)
		if err != nil {
			return out
		}
		out = append(out, b[:n])
	}
}

// countRecords walks the sets of a v9 (setHdr 20) or IPFIX (16) message and
// returns the number of data records, given the record length per template.
func countRecords(t *testing.T, msg []byte, hdr int, tmplSet uint16, recLen map[uint16]int) int {
	n := 0
	for off := hdr; off < len(msg); {
		id := binary.BigEndian.Uint16(msg[off:])
		l := int(binary.BigEndian.Uint16(msg[off+2:]))
		if l < 4 || off+l > len(msg) {
			t.Fatalf("bad set length %d at %d", l, off)
		}
		if id >= 256 {
			n += (l - 4) / recLen[id]
		} else if id != tmplSet {
			t.Fatalf("unexpected set id %d", id)
		}
		off += l
	}
	return n
}

func TestNetFlow9Encoding(t *testing.T) {
	l, c := listen(t)
	e := NewExporter(c)
	e.SourceID = 4711
	e.Boot = time.Unix(1764329000, 0)
	if err := e.Export(testFlows(), time.Unix(1764330005, 0)); err != nil {
		t.Fatal(err)
	}
	total := 0
	for i, m := range readAll(l) {
		if binary.BigEndian.Uint16(m) != 9 || binary.BigEndian.Uint32(m[16:]) != 4711 {
			t.Fatalf("bad header %x", m[:20])
		}
		if binary.BigEndian.Uint32(m[12:]) != uint32(i) {
			t.Fatalf("sequence %d, want %d", binary.BigEndian.Uint32(m[12:]), i)
		}
		if len(m) > 1400 {
			t.Fatalf("message too large: %d", len(m))
		}
		total += countRecords(t, m, 20, 0, map[uint16]int{256: recordLen(false), 257: recordLen(true)})
	}
	if total != 100 {
		t.Fatalf("got %d records, want 100", total)
	}
}

func TestIPFIXEncoding(t *testing.T) {
	l, c := listen(t)
	e := NewIPFIXExporter(c)
	e.DomainID = 4711
	if err := e.Export(testFlows(), time.Unix(1764330005, 0)); err != nil {
		t.Fatal(err)
	}
	total, seq := 0, uint32(0)
	for _, m := range readAll(l) {
		if binary.BigEndian.Uint16(m) != 10 || int(binary.BigEndian.Uint16(m[2:])) != len(m) || binary.BigEndian.Uint32(m[12:]) != 4711 {
			t.Fatalf("bad header %x", m[:16])
		}
		if got := binary.BigEndian.Uint32(m[8:]); got != seq {
			t.Fatalf("sequence %d, want %d", got, seq)
		}
		n := countRecords(t, m, 16, 2, map[uint16]int{256: ipfixRecordLen(false), 257: ipfixRecordLen(true)})
		seq += uint32(n)
		total += n
	}
	if total != 100 {
		t.Fatalf("got %d records, want 100", total)
	}
}

func TestNetFlow5Encoding(t *testing.T) {
	l, c := listen(t)
	e := NewV5Exporter(c)
	if err := e.Export(testFlows(), time.Unix(1764330005, 0)); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, m := range readAll(l) {
		n := int(binary.BigEndian.Uint16(m[2:]))
		if binary.BigEndian.Uint16(m) != 5 || len(m) != 24+48*n || n > 30 {
			t.Fatalf("bad v5 message: version %d count %d len %d", binary.BigEndian.Uint16(m), n, len(m))
		}
		total += n
	}
	if total != 50 { // IPv6 flows cannot be sent with v5
		t.Fatalf("got %d records, want 50", total)
	}
}
