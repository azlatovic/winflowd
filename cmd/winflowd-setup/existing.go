package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"winflowd/internal/config"
)

// This file has no build tag so that the detection rules can be unit-tested
// on any platform; detectExisting (Windows only) fills in the fields.

const setupName = "winflowd-setup.exe"

// Paths used by the installation.
type Paths struct {
	InstallDir string // C:\Program Files\winflowd
	DataRoot   string // C:\ProgramData\winflowd
}

func (p Paths) Exe() string   { return filepath.Join(p.InstallDir, "winflowd.exe") }
func (p Paths) Setup() string { return filepath.Join(p.InstallDir, setupName) }
func (p Paths) INI() string   { return filepath.Join(p.InstallDir, "winflowd.ini") }
func (p Paths) Data() string  { return filepath.Join(p.DataRoot, "data") }
func (p Paths) Logs() string  { return filepath.Join(p.DataRoot, "logs") }

// Existing describes what a previous installation left on this computer.
type Existing struct {
	HasRegistry bool   // Programs and Features entry
	HasService  bool   // Windows service "winflowd"
	HasFiles    bool   // winflowd.exe or winflowd.ini in the install folder
	HasDriver   bool   // WinDivert driver service loaded from our install folder
	HasData     bool   // data / log folders
	Version     string // from the Programs and Features entry
	StartType   string // startup type of the existing service
	Paths       Paths
	Config      config.Config
	HasConfig   bool
}

// Installed reports whether the program itself is (at least partly) installed.
func (e Existing) Installed() bool { return e.HasRegistry || e.HasService || e.HasFiles }

// Complete reports a full installation (entry, service and files).
func (e Existing) Complete() bool { return e.HasRegistry && e.HasService && e.HasFiles }

// AnyTrace reports whether there is anything that Uninstall can remove.
func (e Existing) AnyTrace() bool { return e.Installed() || e.HasDriver || e.HasData }

// dataDirs are the folders with locally stored data and logs.
func (e Existing) dataDirs() []string {
	dirs := []string{e.Paths.DataRoot}
	if e.HasConfig {
		dirs = append(dirs, e.Config.DataDir, e.Config.LogDir)
	}
	return dirs
}

// Status is a one-line description of the current state for the GUI and CLI.
func (e Existing) Status() string {
	switch {
	case e.Complete():
		v := e.Version
		if v == "" {
			v = "unknown"
		}
		return fmt.Sprintf("Installed version: %s (%s)", v, e.Paths.InstallDir)
	case e.Installed():
		var found, missing []string
		add := func(ok bool, name string) {
			if ok {
				found = append(found, name)
			} else {
				missing = append(missing, name)
			}
		}
		add(e.HasFiles, "program files")
		add(e.HasService, "service")
		add(e.HasRegistry, "Programs and Features entry")
		return "winflowd is partially installed: found " + strings.Join(found, ", ") +
			"; missing " + strings.Join(missing, ", ") + ". Uninstall to clean up, or install to repair."
	case e.HasDriver || e.HasData:
		var left []string
		if e.HasData {
			left = append(left, "data and logs in "+e.Paths.DataRoot)
		}
		if e.HasDriver {
			left = append(left, "the WinDivert driver")
		}
		return "Leftovers from a previous installation were found: " + strings.Join(left, "; ") + ". Uninstall to remove them."
	}
	return "winflowd is not installed."
}
