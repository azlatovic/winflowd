// Package cliargs accepts Windows-style options ("/server x", "/server:x",
// "/SILENT") in addition to Go-style ones ("-server x", "--server=x").
package cliargs

import "strings"

// Normalize rewrites every argument that names a known option into Go flag
// syntax: "-name" or "-name=value". Option names are case-insensitive; values
// and positional arguments are left untouched, so paths such as C:\x or a
// value that happens to start with "/" are not changed unless they name a
// known option.
func Normalize(args []string, known []string) []string {
	set := make(map[string]bool, len(known))
	for _, k := range known {
		set[strings.ToLower(k)] = true
	}
	out := make([]string, 0, len(args))
	for i, a := range args {
		if i > 0 && takesValue(args[i-1], set) {
			out = append(out, a) // value of the previous option
			continue
		}
		name, value, hasValue, ok := split(a)
		if !ok || !set[strings.ToLower(name)] {
			out = append(out, a)
			continue
		}
		opt := "-" + strings.ToLower(name)
		if hasValue {
			opt += "=" + value
		}
		out = append(out, opt)
	}
	return out
}

// split parses "/name", "/name:value", "/name=value", "-name", "--name=value".
func split(a string) (name, value string, hasValue, ok bool) {
	switch {
	case strings.HasPrefix(a, "--"):
		a = a[2:]
	case strings.HasPrefix(a, "-"), strings.HasPrefix(a, "/"):
		a = a[1:]
	default:
		return "", "", false, false
	}
	if a == "?" {
		return "help", "", false, true
	}
	if i := strings.IndexAny(a, ":="); i > 0 {
		return a[:i], a[i+1:], true, true
	}
	return a, "", false, a != ""
}

// takesValue reports whether prev is a known option written without an inline
// value; the next argument is then its value only if the option is not a
// boolean. Callers pass boolean options with a "!" prefix in known.
func takesValue(prev string, set map[string]bool) bool {
	name, _, hasValue, ok := split(prev)
	if !ok || hasValue {
		return false
	}
	n := strings.ToLower(name)
	return set[n] && !set["!"+n]
}

// Bool marks an option name as boolean (takes no separate value).
func Bool(name string) []string { return []string{name, "!" + name} }
