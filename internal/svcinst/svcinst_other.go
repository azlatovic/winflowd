//go:build !windows

package svcinst

import "errors"

const Name = "winflowd"

var errNotWindows = errors.New("Windows services are only available on Windows")

func Exists() bool                            { return false }
func Install(string, string, ...string) error { return errNotWindows }
func Start() error                            { return errNotWindows }
func Stop() error                             { return errNotWindows }
func Remove() error                           { return errNotWindows }
func RemoveDriver(string) error               { return errNotWindows }

const (
	StartAuto    = "auto"
	StartDelayed = "delayed"
	StartManual  = "manual"
)

func NormalizeStartType(s string) (string, error) { return StartAuto, nil }
func StartTypeName(string) string                 { return "Automatic" }
func CurrentStartType() (string, bool)            { return "", false }
func DriverImagePath(string) (string, bool)       { return "", false }
