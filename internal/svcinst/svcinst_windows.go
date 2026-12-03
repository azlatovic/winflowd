//go:build windows

// Package svcinst installs, starts, stops and removes the winflowd Windows service.
package svcinst

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	Name        = "winflowd"
	DisplayName = "winflowd NetFlow exporter"
	Description = "Captures this host's network traffic with WinDivert and exports NetFlow v9, IPFIX or NetFlow v5 flows."
)

// Exists reports whether the service is registered.
func Exists() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

// Startup types, as in services.msc.
const (
	StartAuto    = "auto"    // Automatic
	StartDelayed = "delayed" // Automatic (Delayed Start)
	StartManual  = "manual"  // Manual: does not start with Windows
)

// NormalizeStartType maps user spellings to StartAuto / StartDelayed / StartManual.
func NormalizeStartType(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto", "automatic":
		return StartAuto, nil
	case "delayed", "delayed-auto", "automatic-delayed", "delayed-start":
		return StartDelayed, nil
	case "manual", "demand":
		return StartManual, nil
	}
	return "", fmt.Errorf("unknown startup type %q (use auto, delayed or manual)", s)
}

// StartTypeName is the services.msc name of a startup type.
func StartTypeName(t string) string {
	switch t {
	case StartDelayed:
		return "Automatic (Delayed Start)"
	case StartManual:
		return "Manual"
	}
	return "Automatic"
}

// CurrentStartType reports the startup type of the installed service.
func CurrentStartType() (string, bool) {
	m, err := mgr.Connect()
	if err != nil {
		return "", false
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return "", false
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return "", false
	}
	switch {
	case c.StartType == mgr.StartManual || c.StartType == mgr.StartDisabled:
		return StartManual, true
	case c.DelayedAutoStart:
		return StartDelayed, true
	}
	return StartAuto, true
}

// DriverImagePath returns the binary path of a driver service (e.g. "WinDivert").
func DriverImagePath(name string) (string, bool) {
	m, err := mgr.Connect()
	if err != nil {
		return "", false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return "", false
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return "", true
	}
	return c.BinaryPathName, true
}

// Install registers (or re-registers) the service with the given startup
// type (StartAuto, StartDelayed or StartManual) and automatic restart on
// failure. args are passed to exe on start.
func Install(exe string, startType string, args ...string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		DisplayName:      DisplayName,
		Description:      Description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: startType == StartDelayed,
		Dependencies:     []string{"BFE"}, // WinDivert needs the Base Filtering Engine
		ErrorControl:     mgr.ErrorNormal,
	}
	if startType == StartManual {
		cfg.StartType = mgr.StartManual
	}
	s, err := m.OpenService(Name)
	if err == nil { // update existing registration
		defer s.Close()
		cur, err := s.Config()
		if err != nil {
			return err
		}
		cfg.ServiceType = cur.ServiceType
		cfg.ServiceStartName = cur.ServiceStartName
		cfg.BinaryPathName = quoteArgs(exe, args)
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update service: %w", err)
		}
	} else {
		s, err = m.CreateService(Name, exe, cfg, args...)
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		defer s.Close()
	}
	// Restart after 10 s, 30 s, then every 60 s; reset the failure count daily.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

func quoteArgs(exe string, args []string) string {
	s := syscallEscape(exe)
	for _, a := range args {
		s += " " + syscallEscape(a)
	}
	return s
}

func syscallEscape(s string) string { return windows.EscapeArg(s) }

// Start starts the service and waits until it is running.
func Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return errors.New("service stopped right after start (see the log in the logs folder)")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

// Stop stops the service if it is running and waits for it to stop.
func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return err
	}
	if st, err = s.Control(svc.Stop); err != nil {
		return err
	}
	for i := 0; i < 150 && st.State != svc.Stopped; i++ {
		time.Sleep(200 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	if st.State != svc.Stopped {
		return errors.New("service did not stop within 30 s")
	}
	return nil
}

// Remove stops and deletes the service.
func Remove() error {
	_ = Stop()
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	return s.Delete()
}

// RemoveDriver stops and deletes a kernel driver service (e.g. "WinDivert").
// It fails harmlessly while another program still has the driver open; the
// driver is then removed at the next reboot.
func RemoveDriver(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		for i := 0; i < 25 && st.State != svc.Stopped; i++ {
			time.Sleep(200 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
	return s.Delete()
}
