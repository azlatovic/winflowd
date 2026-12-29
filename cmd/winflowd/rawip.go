package main

// looksRawIP reports whether b is the start of an IPv4 / IPv6 packet whose
// length matches the captured packet length.
func looksRawIP(b []byte, wire uint32) bool {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4 && b[0]&0x0f >= 5:
		l := uint32(b[2])<<8 | uint32(b[3])
		return l == wire || l == 0
	case len(b) >= 40 && b[0]>>4 == 6:
		return (uint32(b[4])<<8|uint32(b[5]))+40 == wire
	}
	return false
}

// isEthernetType reports whether b looks like an Ethernet frame with a common
// EtherType (IPv4, IPv6, ARP, VLAN).
func isEthernetType(b []byte) bool {
	if len(b) < 14 {
		return false
	}
	switch uint16(b[12])<<8 | uint16(b[13]) {
	case 0x0800, 0x86DD, 0x0806, 0x8100:
		return true
	}
	return false
}
