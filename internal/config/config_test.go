package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"60": 60 * time.Second, "60s": time.Minute, "15m": 15 * time.Minute,
		"24h": 24 * time.Hour, "1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
		"1d12h": 36 * time.Hour, "0.5": 500 * time.Millisecond,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"abc", "1x", "d"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) should fail", bad)
		}
	}
}

func TestRenderLoadRoundTrip(t *testing.T) {
	c := Default()
	c.Server = "graylog.firma.local"
	c.Port = 9995
	c.Protocol = "netflow5"
	c.SourceName = "PC-01"
	c.Interfaces = []string{"Ethernet", "Ethernet 2", "Wi-Fi"}
	c.DataDir = `C:\ProgramData\winflowd\data`
	c.LogDir = `C:\ProgramData\winflowd\logs`
	c.Retention = 48 * time.Hour
	c.Active = 90 * time.Second
	c.BPF = "not port 3389"
	c.ForwardFilter = true
	c.Engine = "windivert"
	path := filepath.Join(t.TempDir(), "winflowd.ini")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got := Default()
	if err := Load(path, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", got, c)
	}
}

func TestLegacyKeysAndErrors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.ini")
	os.WriteFile(p, []byte("\uFEFF[collector]\r\nserver = 10.0.0.1 ; comment\r\n[capture]\r\nip = 192.168.1.10\r\n[log]\r\nfile_x = 1\r\n"), 0o644)
	c := Default()
	if err := Load(p, &c); err == nil {
		t.Fatal("unknown key must fail")
	}
	os.WriteFile(p, []byte("[collector]\nserver = 10.0.0.1 ; comment\n[capture]\nip = 192.168.1.10\n"), 0o644)
	c = Default()
	if err := Load(p, &c); err != nil {
		t.Fatal(err)
	}
	if c.Server != "10.0.0.1" || len(c.Interfaces) != 1 || c.Interfaces[0] != "192.168.1.10" {
		t.Errorf("unexpected %+v", c)
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestValidHost(t *testing.T) {
	for _, ok := range []string{"10.0.0.1", "graylog", "graylog.firma.local", "a-b.example.com.", "::1"} {
		if !ValidHost(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "-x.com", "a..b", "graylog firma", "x_y.com", "http://x"} {
		if ValidHost(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestInterfaceNameWithHash(t *testing.T) {
	c := Default()
	c.Server = "10.10.200.100"
	c.SourceName = "SRV ; test"
	c.Interfaces = []string{"vEthernet (QLogic BCM5709C Gigabit Ethernet (NDIS VBD Client) #2 - Virtual Switch)", "SRTRSRemoteBackupSite"}
	path := filepath.Join(t.TempDir(), "w.ini")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got := Default()
	if err := Load(path, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Interfaces, c.Interfaces) {
		t.Fatalf("interfaces = %q, want %q", got.Interfaces, c.Interfaces)
	}
	if got.SourceName != c.SourceName {
		t.Fatalf("source name = %q", got.SourceName)
	}
}
