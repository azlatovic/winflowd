//go:build windows

package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"

	"winflowd/internal/config"
	"winflowd/internal/winif"
)

var (
	protocols   = []string{"NetFlow v9", "IPFIX", "NetFlow v5"}
	protocolIDs = []string{"netflow9", "ipfix", "netflow5"}
)

func protoIndex(p string) int {
	for i, id := range protocolIDs {
		if id == p {
			return i
		}
	}
	return 0
}

func openURL(url string) {
	verb, _ := windows.UTF16PtrFromString("open")
	u, _ := windows.UTF16PtrFromString(url)
	windows.ShellExecute(0, verb, u, nil, nil, windows.SW_SHOWNORMAL)
}

// cliCommand returns the winflowd-setup command line equivalent to the
// choices made in the GUI.
func cliCommand(o Options, uninstall, purge bool) string {
	q := func(s string) string { return windows.EscapeArg(s) }
	if uninstall {
		s := "winflowd-setup.exe uninstall"
		if purge {
			s += " /purge"
		}
		return s + " /silent"
	}
	server := o.Server
	if server == "" {
		server = "<IP|FQDN>"
	}
	parts := []string{"winflowd-setup.exe", "install",
		"/server", q(server),
		"/port", strconv.Itoa(o.Port),
		"/protocol", o.Protocol,
		"/source-name", q(o.SourceName),
		"/source-id", strconv.FormatUint(uint64(o.SourceID), 10),
	}
	if o.Interface != "" {
		parts = append(parts, "/interface", q(o.Interface))
	}
	if len(o.Extra) > 0 {
		parts = append(parts, "/extra", q(strings.Join(o.Extra, ",")))
	}
	if o.DelayedStart {
		parts = append(parts, "/delayed-start")
	}
	if !o.StartService {
		parts = append(parts, "/no-start")
	}
	parts = append(parts, "/silent")
	return strings.Join(parts, " ")
}

// runGUI shows the installer window. uninstallMode preselects "Uninstall"
// (used when started from Programs and Features).
func runGUI(uninstallMode bool) {
	ex := detectExisting()
	adapters, def := usableAdapters()

	// Preselect from the existing configuration where possible. The combo box
	// has "Automatic" at index 0, adapters start at index 1.
	primary := def
	auto := ex.HasConfig && ex.Config.AutoInterface()
	extraSel := map[int]bool{}
	if ex.HasConfig {
		for n, spec := range ex.Config.Interfaces {
			if strings.EqualFold(spec, "auto") {
				continue
			}
			if a, err := winif.Find(adapters, spec); err == nil {
				for i := range adapters {
					if adapters[i].GUID == a.GUID {
						if n == 0 {
							primary = i
						} else {
							extraSel[i] = true
						}
					}
				}
			}
		}
	}
	if primary < 0 && len(adapters) > 0 {
		primary = 0
	}
	labels := make([]string, len(adapters))
	for i, a := range adapters {
		labels[i] = a.Label()
		if i == def {
			labels[i] += "  [default route]"
		}
	}
	comboItems := append([]string{"Automatic - follow the default route while running (laptops)"}, labels...)
	comboIndex := primary + 1
	if auto || primary < 0 {
		comboIndex = 0
	}

	var (
		mw                     *walk.MainWindow
		rbInstall, rbUninstall *walk.RadioButton
		settingsBox, uninstBox *walk.GroupBox
		leSource, leServer     *walk.LineEdit
		leCLI                  *walk.LineEdit
		cbIface, cbProto       *walk.ComboBox
		nePort, neSourceID     *walk.NumberEdit
		chkStart, chkPurge     *walk.CheckBox
		chkDelayed             *walk.CheckBox
		status                 *walk.TextLabel
		btnRun, btnClose       *walk.PushButton
		extraChecks            = make([]*walk.CheckBox, len(adapters))
	)

	extraWidgets := []Widget{}
	for i := range adapters {
		extraWidgets = append(extraWidgets, CheckBox{AssignTo: &extraChecks[i], Text: labels[i], Checked: extraSel[i]})
	}
	if len(adapters) <= 1 {
		extraWidgets = append(extraWidgets, Label{Text: "(no other active interfaces)"})
	}

	installedText := "winflowd is not installed."
	if ex.Installed {
		installedText = fmt.Sprintf("Installed version: %s  (%s)", orDash(ex.Version), ex.Paths.InstallDir)
	}
	source := ex.Config.SourceName
	if source == "" {
		source = config.Hostname()
	}
	port := ex.Config.Port
	if port == 0 || !ex.HasConfig {
		port = config.DefaultPortFor(ex.Config.Protocol)
	}

	// options reads the current form state.
	options := func() Options {
		o := Options{
			SourceName:   strings.TrimSpace(leSource.Text()),
			SourceID:     uint32(neSourceID.Value()),
			Server:       strings.TrimSpace(leServer.Text()),
			Port:         int(nePort.Value()),
			Protocol:     protocolIDs[max(cbProto.CurrentIndex(), 0)],
			StartService: chkStart.Checked(),
			DelayedStart: chkDelayed.Checked(),
		}
		p := cbIface.CurrentIndex() - 1 // -1 = Automatic
		if p >= 0 && p < len(adapters) {
			o.Interface = adapters[p].Name
		} else {
			o.Interface = "auto"
		}
		for i, cb := range extraChecks {
			if cb != nil && cb.Checked() && i != p {
				o.Extra = append(o.Extra, adapters[i].Name)
			}
		}
		return o
	}
	updateCLI := func() {
		if leCLI == nil || leSource == nil || neSourceID == nil || leServer == nil || nePort == nil || cbProto == nil ||
			cbIface == nil || chkStart == nil || chkDelayed == nil || chkPurge == nil || rbUninstall == nil {
			return // still being created
		}
		leCLI.SetText(cliCommand(options(), rbUninstall.Checked(), chkPurge.Checked()))
	}
	updateMode := func() {
		if rbUninstall == nil || settingsBox == nil || uninstBox == nil || btnRun == nil {
			return // still being created
		}
		un := rbUninstall.Checked()
		settingsBox.SetEnabled(!un)
		uninstBox.SetEnabled(un)
		if un {
			btnRun.SetText("Uninstall")
		} else if ex.Installed {
			btnRun.SetText("Update")
		} else {
			btnRun.SetText("Install")
		}
		updateCLI()
	}
	syncExtra := func() {
		if cbIface == nil {
			return // event fired while the window is still being created
		}
		p := cbIface.CurrentIndex() - 1
		for i, cb := range extraChecks {
			if cb == nil {
				continue
			}
			if i == p {
				cb.SetChecked(false)
				cb.SetEnabled(false)
			} else {
				cb.SetEnabled(true)
			}
		}
		updateCLI()
	}
	setBusy := func(busy bool) {
		btnRun.SetEnabled(!busy)
		btnClose.SetEnabled(!busy)
		rbInstall.SetEnabled(!busy)
		rbUninstall.SetEnabled(!busy && ex.Installed)
		if busy {
			settingsBox.SetEnabled(false)
			uninstBox.SetEnabled(false)
		} else {
			updateMode()
		}
	}
	progress := func(s string) {
		mw.Synchronize(func() { status.SetText(s) })
	}

	doInstall := func() {
		o := options()
		switch {
		case o.Server == "":
			walk.MsgBox(mw, "winflowd", "Enter the NetFlow collector (IP address or FQDN).", walk.MsgBoxIconWarning)
			return
		case !config.ValidHost(o.Server):
			walk.MsgBox(mw, "winflowd", fmt.Sprintf("%q is not a valid IP address or FQDN.", o.Server), walk.MsgBoxIconWarning)
			return
		case o.SourceName == "" || strings.ContainsAny(o.SourceName, ",;#\"\r\n"):
			walk.MsgBox(mw, "winflowd", "The source name must not be empty or contain , ; # \" characters.", walk.MsgBoxIconWarning)
			return
		case o.Protocol == "netflow5" && o.SourceID > 255:
			walk.MsgBox(mw, "winflowd", "With NetFlow v5 the Source ID is sent as Engine ID and must be 0-255.", walk.MsgBoxIconWarning)
			return
		case o.Interface == "":
			walk.MsgBox(mw, "winflowd", "Select a network interface.", walk.MsgBoxIconWarning)
			return
		}
		setBusy(true)
		go func() {
			warnings, err := Install(o, progress)
			mw.Synchronize(func() {
				setBusy(false)
				if err != nil {
					status.SetText("Installation failed.")
					walk.MsgBox(mw, "winflowd", "Installation failed:\n\n"+err.Error(), walk.MsgBoxIconError)
					return
				}
				msg := "winflowd is installed as a service (" + startTypeName(o.DelayedStart) + ").\n\n" +
					"Program: " + ex.Paths.InstallDir + "\n" +
					"Configuration: " + ex.Paths.INI() + "\n" +
					"Data and logs: " + ex.Paths.DataRoot
				icon := walk.MsgBoxIconInformation
				if len(warnings) > 0 {
					msg += "\n\nWarnings:\n- " + strings.Join(warnings, "\n- ")
					icon = walk.MsgBoxIconWarning
				}
				walk.MsgBox(mw, "winflowd", msg, icon)
				mw.Close()
			})
		}()
	}
	doUninstall := func() {
		purge := chkPurge.Checked()
		q := "Uninstall winflowd?"
		if purge {
			q += "\n\nAll locally stored data and logs will be deleted as well."
		}
		if walk.MsgBox(mw, "winflowd", q, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
		setBusy(true)
		go func() {
			err := Uninstall(purge, progress)
			mw.Synchronize(func() {
				if err != nil {
					setBusy(false)
					walk.MsgBox(mw, "winflowd", "Uninstall failed:\n\n"+err.Error(), walk.MsgBoxIconError)
					return
				}
				walk.MsgBox(mw, "winflowd", "winflowd has been uninstalled.", walk.MsgBoxIconInformation)
				mw.Close()
			})
		}()
	}

	err := MainWindow{
		AssignTo: &mw,
		Title:    "winflowd " + version + " Setup",
		MinSize:  Size{Width: 640, Height: 600},
		Size:     Size{Width: 720, Height: 680},
		Layout:   VBox{},
		Children: []Widget{
			Label{Text: "winflowd - NetFlow exporter for Windows", Font: Font{PointSize: 12, Bold: true}},
			Label{Text: installedText},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					Label{Text: "Installs the program, the Windows service \"winflowd\" and the WinDivert 2.2 packet capture driver (sniff-only)."},
					LinkLabel{Text: `<a href="https://reqrypt.org/windivert.html">more</a>`,
						OnLinkActivated: func(l *walk.LinkLabelLink) { openURL(l.URL()) }},
					HSpacer{},
				},
			},
			GroupBox{
				Title:  "Action",
				Layout: HBox{},
				Children: []Widget{
					RadioButtonGroup{Buttons: []RadioButton{
						{AssignTo: &rbInstall, Text: "Install / update", OnClicked: func() { updateMode() }},
						{AssignTo: &rbUninstall, Text: "Uninstall", OnClicked: func() { updateMode() }},
					}},
					HSpacer{},
				},
			},
			GroupBox{
				AssignTo: &settingsBox,
				Title:    "Settings",
				Layout:   Grid{Columns: 2},
				Children: []Widget{
					Label{Text: "Source name:"},
					LineEdit{AssignTo: &leSource, Text: source},

					Label{Text: "Source ID:"},
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							NumberEdit{AssignTo: &neSourceID, Value: float64(ex.Config.SourceID), MinValue: 0, MaxValue: 4294967295, Decimals: 0, MaxSize: Size{Width: 110}},
							Label{Text: "Observation Domain ID for grouping in the collector (v9/IPFIX: 0-4294967295, v5: 0-255)"},
							HSpacer{},
						},
					},

					Label{Text: "Primary interface:"},
					ComboBox{AssignTo: &cbIface, Model: comboItems, CurrentIndex: comboIndex,
						OnCurrentIndexChanged: func() { syncExtra() }},

					Label{Text: "Additional interfaces:"},
					ScrollView{
						MinSize:  Size{Height: 70},
						MaxSize:  Size{Height: 110},
						Layout:   VBox{MarginsZero: true},
						Children: extraWidgets,
					},

					Label{Text: "NetFlow collector:"},
					LineEdit{AssignTo: &leServer, Text: ex.Config.Server, CueBanner: "IP address or FQDN, e.g. graylog.example.local"},

					Label{Text: "Protocol / port:"},
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							ComboBox{AssignTo: &cbProto, Model: protocols, CurrentIndex: protoIndex(ex.Config.Protocol),
								OnCurrentIndexChanged: func() {
									// Switch between the usual ports (2055 NetFlow, 4739 IPFIX)
									// unless the user has typed a different one.
									if nePort == nil || cbProto == nil {
										return
									}
									cur := int(nePort.Value())
									if cur == config.DefaultPort || cur == config.DefaultIPFIXPort {
										nePort.SetValue(float64(config.DefaultPortFor(protocolIDs[max(cbProto.CurrentIndex(), 0)])))
									}
								}},
							Label{Text: "UDP port:"},
							NumberEdit{AssignTo: &nePort, Value: float64(port), MinValue: 1, MaxValue: 65535, Decimals: 0, MaxSize: Size{Width: 80}},
							HSpacer{},
						},
					},

					Label{Text: "Install folder:"},
					Label{Text: ex.Paths.InstallDir},

					Label{Text: "Data and logs:"},
					Label{Text: ex.Paths.DataRoot + "   (data kept for 24 h - change in winflowd.ini)"},

					Label{Text: "Service:"},
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							CheckBox{AssignTo: &chkStart, Text: "Start after installation", Checked: true},
							CheckBox{AssignTo: &chkDelayed, Text: "Delayed start", Checked: false},
							HSpacer{},
						},
					},
				},
			},
			GroupBox{
				AssignTo: &uninstBox,
				Title:    "Uninstall",
				Layout:   VBox{},
				Children: []Widget{
					CheckBox{AssignTo: &chkPurge, Text: "Also delete locally stored data and logs (" + ex.Paths.DataRoot + ")"},
				},
			},
			TextLabel{AssignTo: &status, Text: " ", MinSize: Size{Width: 400}},
			VSpacer{},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &btnRun, Text: "Install", MinSize: Size{Width: 110}, OnClicked: func() {
						if rbUninstall.Checked() {
							doUninstall()
						} else {
							doInstall()
						}
					}},
					PushButton{AssignTo: &btnClose, Text: "Close", OnClicked: func() { mw.Close() }},
				},
			},
			GroupBox{
				Title:  "Equivalent command line",
				Layout: HBox{},
				Children: []Widget{
					LineEdit{AssignTo: &leCLI, ReadOnly: true, Font: Font{Family: "Consolas", PointSize: 9}},
					PushButton{Text: "Copy", OnClicked: func() {
						if err := walk.Clipboard().SetText(leCLI.Text()); err == nil {
							status.SetText("Command copied to the clipboard.")
						}
					}},
				},
			},
		},
	}.Create()
	if err != nil {
		walk.MsgBox(nil, "winflowd", "Cannot create the window: "+err.Error(), walk.MsgBoxIconError)
		return
	}

	// Keep the command line in sync with every option.
	for _, ev := range []*walk.Event{
		leSource.TextChanged(), neSourceID.ValueChanged(), leServer.TextChanged(), cbProto.CurrentIndexChanged(),
		nePort.ValueChanged(), chkStart.CheckedChanged(), chkDelayed.CheckedChanged(), chkPurge.CheckedChanged(),
		rbInstall.CheckedChanged(), rbUninstall.CheckedChanged(),
	} {
		ev.Attach(updateCLI)
	}
	for _, cb := range extraChecks {
		if cb != nil {
			cb.CheckedChanged().Attach(updateCLI)
		}
	}

	if uninstallMode && ex.Installed {
		rbUninstall.SetChecked(true)
	} else {
		rbInstall.SetChecked(true)
	}
	rbUninstall.SetEnabled(ex.Installed)
	if len(adapters) == 0 {
		status.SetText("No active network interface with an IPv4 address was found.")
	}
	if !isAdmin() {
		status.SetText("Run the setup program as administrator.")
		btnRun.SetEnabled(false)
	}
	updateMode()
	syncExtra()
	mw.Run()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
