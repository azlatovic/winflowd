//go:build !windows

package main

import (
	"context"
	"errors"
)

func isWindowsService() bool { return false }

func runAsService(func(context.Context) error) error {
	return errors.New("service mode is only available on Windows")
}
