//go:build !windows

package main

import (
	"errors"
	"net/netip"
)

// Live capture is implemented only for Windows (WinDivert). On other systems
// this build can still replay capture files with -r (useful for testing).

var errNoLive = errors.New("live capture is only supported in the Windows build; use -r <file.pcap>")

func listInterfaces() error { return errNoLive }

func openLive([]string, bool, string) (PacketSource, []LiveInfo, string, error) {
	return nil, nil, "", errNoLive
}

func wantedIfIndexes([]string) ([]uint32, error) { return nil, errNoLive }

func localPrefixes() []netip.Prefix { return nil }
