package main

import "testing"

func TestRawIPDetection(t *testing.T) {
	v4 := make([]byte, 60)
	v4[0], v4[2], v4[3] = 0x45, 0, 60
	if !looksRawIP(v4, 60) || isEthernetType(v4) {
		t.Fatal("IPv4 packet without Ethernet header not recognised")
	}
	if looksRawIP(v4, 1514) {
		t.Fatal("length mismatch must not look like raw IP")
	}
	v6 := make([]byte, 80)
	v6[0], v6[4], v6[5] = 0x60, 0, 40
	if !looksRawIP(v6, 80) {
		t.Fatal("IPv6 packet without Ethernet header not recognised")
	}
	eth := ethTCP(50000, 40)
	if !isEthernetType(eth) || looksRawIP(eth, 54) {
		t.Fatal("Ethernet frame misdetected")
	}
}
