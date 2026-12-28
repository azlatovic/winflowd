package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

// ethTCP builds an Ethernet/IPv4/TCP frame header for a large-send-offload
// packet as the NDIS capture sees it (IP length field 0, frame 64 KB).
func ethTCP(srcPort uint16, ipLen uint16) []byte {
	b := make([]byte, 14+20+20)
	b[12], b[13] = 0x08, 0x00
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], ipLen)
	ip[8], ip[9] = 64, 6
	copy(ip[12:], []byte{192, 168, 101, 251})
	copy(ip[16:], []byte{10, 10, 200, 50})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:], srcPort)
	binary.BigEndian.PutUint16(tcp[2:], 445)
	tcp[12] = 5 << 4
	tcp[13] = 0x18 // PSH ACK
	return b
}

func TestDecodeHeadersWithWireLength(t *testing.T) {
	dec, err := NewDecoder(layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	// LSO packet: IP length 0, only headers captured, 64000 bytes on the wire.
	pi, ok := dec.Decode(ethTCP(50000, 0), 64014, time.Now())
	if !ok || pi.Length != 64000 || pi.Key.DstPort != 445 || pi.Key.Proto != 6 {
		t.Fatalf("LSO: ok=%v length=%d key=%+v", ok, pi.Length, pi.Key)
	}
	// Normal packet with Ethernet padding: the IP length wins.
	pi, ok = dec.Decode(ethTCP(50000, 40), 60, time.Now())
	if !ok || pi.Length != 40 {
		t.Fatalf("padded: ok=%v length=%d", ok, pi.Length)
	}
	// Truncated headers of a 1514-byte frame.
	pi, ok = dec.Decode(ethTCP(50000, 1500), 1514, time.Now())
	if !ok || pi.Length != 1500 {
		t.Fatalf("truncated: ok=%v length=%d", ok, pi.Length)
	}
}

func benchPipeline(b *testing.B, fullCopy bool) {
	dec, _ := NewDecoder(layers.LinkTypeEthernet)
	local := netip.MustParseAddr("192.168.101.251")
	table := NewFlowTable(65536, Timeouts{Inactive: 15 * time.Second, Active: time.Minute, TCPFin: 5 * time.Second},
		func(a netip.Addr) bool { return a == local })
	hdrs := make([][]byte, 64)
	for i := range hdrs {
		hdrs[i] = ethTCP(uint16(50000+i), 0)
	}
	const wire = 64014
	frame := make([]byte, wire)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := hdrs[i%len(hdrs)]
		data := h
		if fullCopy { // old behaviour: the whole frame copied for every packet
			copy(frame, h)
			data = make([]byte, wire)
			copy(data, frame)
		}
		pi, ok := dec.Decode(data, wire, now)
		if !ok {
			b.Fatal("decode")
		}
		pi.Dir = 1
		pi.Key.IfIndex = 7
		table.Update(&pi)
	}
}

func BenchmarkPipelineFullFrameCopy(b *testing.B) { benchPipeline(b, true) }
func BenchmarkPipelineHeadersOnly(b *testing.B)   { benchPipeline(b, false) }
