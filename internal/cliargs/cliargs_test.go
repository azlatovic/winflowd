package cliargs

import (
	"reflect"
	"testing"
)

func known() []string {
	k := []string{"server", "port", "source-name", "interface", "help"}
	k = append(k, Bool("silent")...)
	k = append(k, Bool("no-start")...)
	return k
}

func TestNormalize(t *testing.T) {
	cases := []struct{ in, want []string }{
		{[]string{"/server", "10.0.0.5", "/PORT:2055", "/SILENT"}, []string{"-server", "10.0.0.5", "-port=2055", "-silent"}},
		{[]string{"-server=x", "--port", "9", "-silent"}, []string{"-server=x", "-port", "9", "-silent"}},
		{[]string{"/Source-Name:PC 01", "/interface", "Ethernet 2", "/no-start"}, []string{"-source-name=PC 01", "-interface", "Ethernet 2", "-no-start"}},
		{[]string{"/?"}, []string{"-help"}},
		// a value that starts with "/" after a value-taking option stays as is
		{[]string{"/source-name", "/silent"}, []string{"-source-name", "/silent"}},
		// unknown options are left for the flag package to report
		{[]string{"/bogus", "x"}, []string{"/bogus", "x"}},
		{[]string{"/server", "C:\\x"}, []string{"-server", "C:\\x"}},
	}
	for _, c := range cases {
		if got := Normalize(c.in, known()); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
