//go:build !windows

package svcinst

import "errors"

const Name = "winflowd"

var errNotWindows = errors.New("Windows services are only available on Windows")

func Exists() bool                          { return false }
func Install(string, bool, ...string) error { return errNotWindows }
func Start() error                          { return errNotWindows }
func Stop() error                           { return errNotWindows }
func Remove() error                         { return errNotWindows }
func RemoveDriver(string) error             { return errNotWindows }
