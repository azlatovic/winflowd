//go:build windows

package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"winflowd/internal/config"
	"winflowd/internal/svcinst"
)

//go:embed payload/winflowd.exe
var payloadExe []byte

//go:embed payload/README.md
var payloadReadme []byte

//go:embed payload/WinDivert.dll
var payloadWinDivertDLL []byte

//go:embed payload/WinDivert64.sys
var payloadWinDivertSys []byte

//go:embed payload/LICENSE-WinDivert.txt
var payloadWinDivertLicense []byte

//go:embed payload/LICENSE
var payloadLicense []byte

//go:embed payload/THIRD_PARTY_NOTICES.md
var payloadNotices []byte

const (
	productName = "winflowd NetFlow exporter"
	publisher   = "winflowd project"
	uninstKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winflowd`
	setupName   = "winflowd-setup.exe"
)

// projectURL is shown in Programs and Features; set at build time with
// -ldflags "-X main.projectURL=https://github.com/<owner>/winflowd".
var projectURL = ""

// Options are the choices made in the GUI or on the command line.
type Options struct {
	SourceName   string
	SourceID     uint32   // NetFlow v9 Source ID / Observation Domain ID (v5: Engine ID 0-255)
	Interface    string   // primary interface (friendly name)
	Extra        []string // additional interfaces
	Server       string
	Protocol     string // netflow9 / netflow5
	Port         int
	StartService bool
	DelayedStart bool // Automatic (Delayed Start) instead of Automatic
}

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

func defaultPaths() Paths {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || pf == "" {
		pf = os.Getenv("ProgramW6432")
		if pf == "" {
			pf = `C:\Program Files`
		}
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || pd == "" {
		pd = `C:\ProgramData`
	}
	return Paths{InstallDir: filepath.Join(pf, "winflowd"), DataRoot: filepath.Join(pd, "winflowd")}
}

// Existing describes a previous installation, if any.
type Existing struct {
	Installed bool
	Version   string
	Paths     Paths
	Config    config.Config
	HasConfig bool
}

func detectExisting() Existing {
	e := Existing{Paths: defaultPaths(), Config: config.Default()}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstKey, registry.QUERY_VALUE); err == nil {
		e.Installed = true
		e.Version, _, _ = k.GetStringValue("DisplayVersion")
		if loc, _, err := k.GetStringValue("InstallLocation"); err == nil && loc != "" {
			e.Paths.InstallDir = loc
		}
		k.Close()
	}
	if svcinst.Exists() {
		e.Installed = true
	}
	if _, err := os.Stat(e.Paths.INI()); err == nil {
		c := config.Default()
		if config.Load(e.Paths.INI(), &c) == nil {
			e.Config, e.HasConfig = c, true
		}
	}
	return e
}

func isAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// writeIfChanged writes data unless the file already has exactly that content.
// A loaded WinDivert driver keeps WinDivert64.sys locked, so identical files
// are left alone; if the content differs the driver is unloaded first.
func writeIfChanged(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	err := writeFileAtomic(path, data)
	if err != nil && strings.EqualFold(filepath.Base(path), "WinDivert64.sys") {
		_ = svcinst.RemoveDriver("WinDivert")
		err = writeFileAtomic(path, data)
	}
	return err
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	// The old exe may still be briefly locked after the service stopped.
	var err error
	for i := 0; i < 20; i++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	os.Remove(tmp)
	return err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data)
}

// Install performs a fresh install or an update of an existing one.
func Install(o Options, progress func(string)) (warnings []string, err error) {
	if !isAdmin() {
		return nil, errors.New("administrator rights are required (run as administrator)")
	}
	ex := detectExisting()
	p := ex.Paths

	if svcinst.Exists() {
		progress("Stopping the existing service...")
		if err := svcinst.Stop(); err != nil {
			return nil, fmt.Errorf("stopping the service: %w", err)
		}
	}

	progress("Copying files to " + p.InstallDir + "...")
	for _, d := range []string{p.InstallDir, p.Data(), p.Logs()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("creating folder %s: %w", d, err)
		}
	}
	if err := writeFileAtomic(p.Exe(), payloadExe); err != nil {
		return nil, fmt.Errorf("copying winflowd.exe: %w", err)
	}
	for name, data := range map[string][]byte{
		"WinDivert.dll":         payloadWinDivertDLL,
		"WinDivert64.sys":       payloadWinDivertSys,
		"LICENSE-WinDivert.txt": payloadWinDivertLicense,
	} {
		if err := writeIfChanged(filepath.Join(p.InstallDir, name), data); err != nil {
			return nil, fmt.Errorf("copying %s: %w", name, err)
		}
	}
	_ = writeIfChanged(filepath.Join(p.InstallDir, "README.md"), payloadReadme)
	_ = writeIfChanged(filepath.Join(p.InstallDir, "LICENSE.txt"), payloadLicense)
	_ = writeIfChanged(filepath.Join(p.InstallDir, "THIRD_PARTY_NOTICES.md"), payloadNotices)
	self, _ := os.Executable()
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(p.Setup())) {
		if err := copyFile(self, p.Setup()); err != nil {
			return nil, fmt.Errorf("copying the setup program: %w", err)
		}
	}

	progress("Writing configuration " + p.INI() + "...")
	c := ex.Config // keeps settings that the installer does not ask about
	c.SourceName = o.SourceName
	c.SourceID = uint(o.SourceID)
	c.Server = o.Server
	c.Port = o.Port
	c.Protocol = o.Protocol
	c.Interfaces = append([]string{o.Interface}, o.Extra...)
	if !ex.HasConfig {
		c.DataDir, c.LogDir = p.Data(), p.Logs()
		c.Retention = 24 * time.Hour
		c.StoreFlows = true
	}
	if err := c.Normalize(); err != nil {
		return nil, err
	}
	if err := config.Save(p.INI(), c); err != nil {
		return nil, fmt.Errorf("writing configuration: %w", err)
	}

	progress("Registering the service (" + startTypeName(o.DelayedStart) + ")...")
	if err := svcinst.Install(p.Exe(), o.DelayedStart, "-c", p.INI()); err != nil {
		return nil, err
	}

	progress("Registering in Programs and Features...")
	if err := writeUninstallEntry(p); err != nil {
		warnings = append(warnings, "could not register in Programs and Features: "+err.Error())
	}

	if o.StartService {
		progress("Starting the service...")
		if err := svcinst.Start(); err != nil {
			warnings = append(warnings, "the service did not start: "+err.Error()+" (logs: "+p.Logs()+")")
		} else if msg := checkStartup(p, 8*time.Second); msg != "" {
			warnings = append(warnings, msg)
		}
	}
	progress("Installation completed.")
	return warnings, nil
}

func writeUninstallEntry(p Paths) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	setup := `"` + p.Setup() + `"`
	size := uint32((len(payloadExe) + 8<<20) / 1024)
	if st, err := os.Stat(p.Setup()); err == nil {
		size = uint32((int64(len(payloadExe)) + st.Size()) / 1024)
	}
	for name, v := range map[string]string{
		"DisplayName":          productName,
		"DisplayVersion":       version,
		"Publisher":            publisher,
		"InstallLocation":      p.InstallDir,
		"DisplayIcon":          p.Exe(),
		"UninstallString":      setup + " uninstall -gui",
		"QuietUninstallString": setup + " uninstall -quiet",
		"ModifyPath":           setup,
		"InstallDate":          time.Now().Format("20060102"),
		"Comments":             "Data: " + p.DataRoot,
	} {
		if err := k.SetStringValue(name, v); err != nil {
			return err
		}
	}
	if projectURL != "" {
		k.SetStringValue("URLInfoAbout", projectURL)
		k.SetStringValue("HelpLink", projectURL)
	}
	k.SetDWordValue("EstimatedSize", size)
	k.SetDWordValue("NoRepair", 1)
	return nil
}

// Uninstall removes the service, program files and (optionally) data and logs.
func Uninstall(purge bool, progress func(string)) error {
	if !isAdmin() {
		return errors.New("administrator rights are required (run as administrator)")
	}
	ex := detectExisting()
	p := ex.Paths

	progress("Stopping and removing the service...")
	if err := svcinst.Remove(); err != nil {
		return fmt.Errorf("removing the service: %w", err)
	}
	progress("Removing the WinDivert driver...")
	if err := svcinst.RemoveDriver("WinDivert"); err != nil {
		progress("The WinDivert driver is in use by another program or already removed; its files will be deleted after a reboot.")
	}
	progress("Deleting files from " + p.InstallDir + "...")
	self, _ := os.Executable()
	entries, _ := os.ReadDir(p.InstallDir)
	for _, e := range entries {
		path := filepath.Join(p.InstallDir, e.Name())
		if strings.EqualFold(filepath.Clean(path), filepath.Clean(self)) {
			continue // deleted after we exit, see scheduleSelfDelete
		}
		if err := removeWithRetry(path); err != nil {
			if p16, e := windows.UTF16PtrFromString(path); e == nil &&
				windows.MoveFileEx(p16, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT) == nil {
				progress("File " + e2s(path) + " will be deleted after a reboot.")
			} else {
				progress("Warning: " + err.Error())
			}
		}
	}
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstKey)

	if purge {
		progress("Deleting data and logs from " + p.DataRoot + "...")
		dirs := []string{p.DataRoot}
		if ex.HasConfig { // also custom locations from the ini
			dirs = append(dirs, ex.Config.DataDir, ex.Config.LogDir)
		}
		for _, d := range dirs {
			if d != "" && isSafeToPurge(d) {
				os.RemoveAll(d)
			}
		}
	} else {
		progress("Data and logs were kept in " + p.DataRoot)
	}

	if strings.HasPrefix(strings.ToLower(filepath.Clean(self)), strings.ToLower(filepath.Clean(p.InstallDir))+`\`) {
		scheduleSelfDelete(self, p.InstallDir)
	} else {
		os.Remove(p.InstallDir) // only succeeds if empty
	}
	progress("Uninstall completed.")
	return nil
}

// isSafeToPurge refuses to delete obviously wrong paths (drive roots, Windows dirs).
func isSafeToPurge(d string) bool {
	d = filepath.Clean(d)
	if len(d) <= 3 || !filepath.IsAbs(d) {
		return false
	}
	low := strings.ToLower(d)
	for _, bad := range []string{`\windows`, `\program files`, `\users`} {
		if strings.HasSuffix(low, bad) {
			return false
		}
	}
	return strings.Contains(low, "winflowd")
}

func removeWithRetry(path string) error {
	var err error
	for i := 0; i < 10; i++ {
		if err = os.RemoveAll(path); err == nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return err
}

// scheduleSelfDelete removes the running uninstaller and the (then empty)
// install directory once this process has exited. A hidden cmd.exe retries
// for up to a minute; as a fallback the file is deleted at the next reboot.
func scheduleSelfDelete(exe, dir string) {
	if p, err := windows.UTF16PtrFromString(exe); err == nil {
		windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	script := fmt.Sprintf(`/c for /l %%i in (1,1,60) do (ping -n 2 127.0.0.1 >nul & del /f /q "%s" >nul 2>&1 & if not exist "%s" (rmdir "%s" >nul 2>&1 & exit /b 0))`, exe, exe, dir)
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `cmd.exe ` + script,
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	_ = cmd.Start()
}

func e2s(p string) string { return filepath.Base(p) }

// checkStartup waits briefly and reads today's log written since the last
// service start, so that problems such as a driver blocked by antivirus are
// reported by the installer right away. Returns "" when capture started.
func checkStartup(p Paths, wait time.Duration) string {
	logFile := filepath.Join(p.Logs(), "winflowd-"+time.Now().Format("2006-01-02")+".log")
	var text string
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		time.Sleep(500 * time.Millisecond)
		data, err := os.ReadFile(logFile)
		if err != nil {
			continue
		}
		text = string(data)
		if i := strings.LastIndex(text, " config: "); i >= 0 {
			text = text[i:] // only the current start
		}
		if strings.Contains(text, "WinDivert filter:") {
			return "" // capture is running
		}
		if strings.Contains(text, "stopped with error") || strings.Contains(text, "waiting for the interface") {
			break
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "stopped with error") {
			return "the service failed to start: " + strings.TrimSpace(line[strings.Index(line, "stopped with error"):])
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "waiting for the interface"); i >= 0 {
			msg := strings.TrimSpace(line)
			if j := strings.Index(msg, " "); j >= 0 { // drop the date
				if k := strings.Index(msg[j+1:], " "); k >= 0 {
					msg = msg[j+k+2:]
				}
			}
			return "the service is running but waits for its interface: " + msg
		}
	}
	if text == "" {
		return "the service started, but no log has been written yet (" + logFile + ")"
	}
	return ""
}

func startTypeName(delayed bool) string {
	if delayed {
		return "Automatic, Delayed Start"
	}
	return "Automatic"
}
