package main

import (
	"strings"
	"testing"
)

func TestExistingStatus(t *testing.T) {
	p := Paths{InstallDir: `C:\Program Files\winflowd`, DataRoot: `C:\ProgramData\winflowd`}
	cases := []struct {
		name                          string
		e                             Existing
		installed, complete, anyTrace bool
		status                        string
	}{
		{"nothing", Existing{Paths: p}, false, false, false, "not installed"},
		{"complete", Existing{Paths: p, HasRegistry: true, HasService: true, HasFiles: true, Version: "1.0.1"}, true, true, true, "Installed version: 1.0.1"},
		{"files only", Existing{Paths: p, HasFiles: true}, true, false, true, "found program files; missing service, Programs and Features entry"},
		{"service only", Existing{Paths: p, HasService: true}, true, false, true, "found service; missing program files, Programs and Features entry"},
		{"data only", Existing{Paths: p, HasData: true}, false, false, true, `data and logs in C:\ProgramData\winflowd`},
		{"driver only", Existing{Paths: p, HasDriver: true}, false, false, true, "the WinDivert driver"},
	}
	for _, c := range cases {
		if c.e.Installed() != c.installed || c.e.Complete() != c.complete || c.e.AnyTrace() != c.anyTrace {
			t.Errorf("%s: installed=%v complete=%v anyTrace=%v", c.name, c.e.Installed(), c.e.Complete(), c.e.AnyTrace())
		}
		if !strings.Contains(c.e.Status(), c.status) {
			t.Errorf("%s: status %q does not contain %q", c.name, c.e.Status(), c.status)
		}
	}
}
