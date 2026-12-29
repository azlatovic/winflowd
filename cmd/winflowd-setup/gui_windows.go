//go:build windows

package main

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"

	"winflowd/internal/config"
	"winflowd/internal/svcinst"
	"winflowd/internal/winif"
)

var (
	protocols   = []string{"NetFlow v9", "IPFIX", "NetFlow v5"}
	protocolIDs = []string{"netflow9", "ipfix", "netflow5"}

	startupNames = []string{"Automatic", "Automatic (delayed start)", "Manual (does not start with Windows)"}
	startupIDs   = []string{svcinst.StartAuto, svcinst.StartDelayed, svcinst.StartManual}
)

func indexOf(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return 0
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
		"/protocol", o.Protocol,
		"/port", strconv.Itoa(o.Port),
		"/source-id", strconv.FormatUint(uint64(o.SourceID), 10),
		"/source-name", q(o.SourceName),
	}
	if o.Interface != "" {
		parts = append(parts, "/interface", q(o.Interface))
	}
	if len(o.Extra) > 0 {
		parts = append(parts, "/extra", q(strings.Join(o.Extra, ",")))
	}
	if o.Startup != "" && o.Startup != svcinst.StartAuto {
		parts = append(parts, "/startup", o.Startup)
	}
	if !o.StartService {
		parts = append(parts, "/no-start")
	}
	if o.Engine == "windivert" {
		parts = append(parts, "/engine windivert")
	}
	if !o.ForwardFilter {
		parts = append(parts, "/no-forward-filter")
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

	source := ex.Config.SourceName
	if source == "" {
		source = config.Hostname()
	}
	port := ex.Config.Port
	if port == 0 || !ex.HasConfig {
		port = config.DefaultPortFor(ex.Config.Protocol)
	}
	// Only leftovers (data, driver) but no program: preselect purging them.
	onlyLeftovers := !ex.Installed() && ex.AnyTrace()

	var (
		mw                      *walk.MainWindow
		rbInstall, rbUninstall  *walk.RadioButton
		uninstOpts              *walk.Composite
		tabs                    *walk.TabWidget
		pageCollector           *walk.TabPage
		pageIfaces, pageOptions *walk.TabPage
		cbStartup, cbIface      *walk.ComboBox
		cbEngine                *walk.ComboBox
		cbProto                 *walk.ComboBox
		chkStartNow, chkPurge   *walk.CheckBox
		chkFwd                  *walk.CheckBox
		leServer, leSource      *walk.LineEdit
		leCLI                   *walk.LineEdit
		nePort, neSourceID      *walk.NumberEdit
		status                  *walk.TextLabel
		btnRun, btnClose        *walk.PushButton
		extraChecks             = make([]*walk.CheckBox, len(adapters))
	)

	// Additional interfaces: a short scrollable list of check boxes, or a
	// plain note in one line when there is only one adapter.
	var extraList Widget = Label{Text: "(no other active interfaces)"}
	if len(adapters) > 1 {
		boxes := []Widget{}
		for i := range adapters {
			boxes = append(boxes, CheckBox{AssignTo: &extraChecks[i], Text: labels[i], Checked: extraSel[i]})
		}
		// Up to five interfaces are shown at once; a longer list scrolls, so the
		// window keeps its height on small screens.
		list := VBox{MarginsZero: true, Alignment: AlignHNearVNear}
		if len(adapters) > 5 {
			extraList = ScrollView{
				HorizontalFixed: true,
				MinSize:         Size{Height: 5 * 26},
				MaxSize:         Size{Height: 5 * 26},
				Layout:          list,
				Children:        boxes,
			}
		} else {
			extraList = Composite{Layout: list, Children: boxes}
		}
	}

	// options reads the current form state.
	options := func() Options {
		o := Options{
			Server:        strings.TrimSpace(leServer.Text()),
			Protocol:      protocolIDs[max(cbProto.CurrentIndex(), 0)],
			Port:          int(nePort.Value()),
			SourceID:      uint32(neSourceID.Value()),
			SourceName:    strings.TrimSpace(leSource.Text()),
			Startup:       startupIDs[max(cbStartup.CurrentIndex(), 0)],
			StartService:  chkStartNow.Checked(),
			ForwardFilter: chkFwd.Checked(),
			Engine:        engineIDs[max(cbEngine.CurrentIndex(), 0)],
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
	ready := func() bool {
		return leCLI != nil && leServer != nil && leSource != nil && nePort != nil && neSourceID != nil &&
			cbProto != nil && cbIface != nil && cbStartup != nil && chkStartNow != nil && chkPurge != nil && chkFwd != nil && cbEngine != nil &&
			rbUninstall != nil && tabs != nil && pageCollector != nil && pageIfaces != nil && pageOptions != nil &&
			uninstOpts != nil && btnRun != nil
	}
	updateCLI := func() {
		if ready() {
			leCLI.SetText(cliCommand(options(), rbUninstall.Checked(), chkPurge.Checked()))
		}
	}
	// setSettingsEnabled enables or disables the tabs and their contents.
	setSettingsEnabled := func(on bool) {
		tabs.SetEnabled(on)
		for _, pg := range []*walk.TabPage{pageCollector, pageIfaces, pageOptions} {
			pg.SetEnabled(on)
		}
	}
	updateMode := func() {
		if !ready() {
			return // event fired while the window is still being created
		}
		// The radio buttons live in separate columns (separate groups), so
		// Windows does not make them exclusive: Uninstall wins, Install follows.
		un := rbUninstall.Checked()
		if rbInstall.Checked() == un {
			rbInstall.SetChecked(!un)
		}
		setSettingsEnabled(!un)
		uninstOpts.SetEnabled(un)
		switch {
		case un:
			btnRun.SetText("Uninstall")
		case ex.Complete():
			btnRun.SetText("Update")
		default:
			btnRun.SetText("Install")
		}
		updateCLI()
	}
	setAction := func(uninstall bool) {
		if rbInstall == nil || rbUninstall == nil {
			return
		}
		rbUninstall.SetChecked(uninstall)
		rbInstall.SetChecked(!uninstall)
		updateMode()
	}
	syncExtra := func() {
		if cbIface == nil {
			return
		}
		p := cbIface.CurrentIndex() - 1
		for i, cb := range extraChecks {
			if cb == nil {
				continue
			}
			// The primary interface is not offered again as an additional one.
			if i == p {
				cb.SetChecked(false)
			}
			cb.SetVisible(i != p)
		}
		updateCLI()
	}
	setBusy := func(busy bool) {
		btnRun.SetEnabled(!busy)
		btnClose.SetEnabled(!busy)
		rbInstall.SetEnabled(!busy)
		rbUninstall.SetEnabled(!busy && ex.AnyTrace())
		if busy {
			uninstOpts.SetEnabled(false)
			setSettingsEnabled(false)
		} else {
			updateMode()
		}
	}
	progress := func(s string) {
		mw.Synchronize(func() { status.SetText(s) })
	}

	doInstall := func() {
		o := options()
		fail := func(msg string, focus walk.Widget) {
			tabs.SetCurrentIndex(0) // all checked fields are on the Collector tab
			walk.MsgBox(mw, "winflowd", msg, walk.MsgBoxIconWarning)
			if focus != nil {
				focus.SetFocus()
			}
		}
		switch {
		case o.Server == "":
			fail("Enter the NetFlow collector (IP address or FQDN).", leServer)
			return
		case !config.ValidHost(o.Server):
			fail(fmt.Sprintf("%q is not a valid IP address or FQDN.", o.Server), leServer)
			return
		case o.Protocol == "netflow5" && o.SourceID > 255:
			fail("With NetFlow v5 the Source ID is sent as Engine ID and must be 0-255.", neSourceID)
			return
		case o.SourceName == "" || strings.ContainsAny(o.SourceName, ",;#\"\r\n"):
			fail("The source name must not be empty or contain , ; # \" characters.", leSource)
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
				msg := "winflowd is installed as a service (startup type " + svcinst.StartTypeName(o.Startup) + ").\n\n" +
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

	muted := walk.RGB(110, 110, 110)
	hint := func(text string) Widget {
		return TextLabel{Text: text, TextColor: muted, Font: Font{PointSize: 8}}
	}

	err := MainWindow{
		AssignTo: &mw,
		Title:    "winflowd " + version + " Setup",
		MinSize:  Size{Width: 640, Height: 480},
		Size:     Size{Width: 740, Height: 560},
		Layout:   VBox{Alignment: AlignHNearVNear},
		Children: []Widget{
			Label{Text: "winflowd - NetFlow exporter for Windows", Font: Font{PointSize: 12, Bold: true}},
			TextLabel{Text: ex.Status()},

			GroupBox{
				Title:  "Action",
				Layout: HBox{Alignment: AlignHNearVCenter, Spacing: 48},
				Children: []Widget{
					RadioButtonGroup{Buttons: []RadioButton{
						{AssignTo: &rbInstall, Text: "Install / update", OnClicked: func() { setAction(false) }},
					}},
					Composite{
						Layout: HBox{MarginsZero: true, Alignment: AlignHNearVCenter, Spacing: 24},
						Children: []Widget{
							RadioButtonGroup{Buttons: []RadioButton{
								{AssignTo: &rbUninstall, Text: "Uninstall", OnClicked: func() { setAction(true) }},
							}},
							Composite{
								AssignTo: &uninstOpts,
								Layout:   HBox{MarginsZero: true, Alignment: AlignHNearVCenter},
								Children: []Widget{
									CheckBox{AssignTo: &chkPurge, Checked: onlyLeftovers, Text: "Also delete local data and logs",
										ToolTipText: ex.Paths.DataRoot},
								},
							},
						},
					},
					HSpacer{},
				},
			},

			TabWidget{
				AssignTo: &tabs,
				Pages: []TabPage{
					{
						AssignTo: &pageCollector,
						Title:    "Collector *",
						Layout:   Grid{Columns: 2, Alignment: AlignHNearVNear},
						Children: []Widget{
							Label{Text: "NetFlow collector *"},
							left(LineEdit{AssignTo: &leServer, Text: ex.Config.Server, CueBanner: "IP address or FQDN",
								MinSize: Size{Width: 240}, MaxSize: Size{Width: 240}}),

							Label{Text: "Protocol / port *"},
							Composite{
								Layout: HBox{MarginsZero: true, Alignment: AlignHNearVCenter},
								Children: []Widget{
									ComboBox{AssignTo: &cbProto, Model: protocols, CurrentIndex: indexOf(protocolIDs, ex.Config.Protocol),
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
											updateCLI()
										}},
									Label{Text: "UDP port:"},
									NumberEdit{AssignTo: &nePort, Value: float64(port), MinValue: 1, MaxValue: 65535, Decimals: 0, MinSize: Size{Width: 55}, MaxSize: Size{Width: 55}},
									HSpacer{},
								},
							},

							VSpacer{ColumnSpan: 2, Size: 6},

							Label{Text: "Source ID:"},
							Composite{
								Layout: HBox{MarginsZero: true, Alignment: AlignHNearVCenter},
								Children: []Widget{
									NumberEdit{AssignTo: &neSourceID, Value: float64(ex.Config.SourceID), MinValue: 0, MaxValue: 4294967295, Decimals: 0,
										MinSize: Size{Width: 90}, MaxSize: Size{Width: 90}},
									HSpacer{},
								},
							},
							Label{Text: ""},
							hint("Sent with every flow, to group computers in the collector. Range 0-4294967295 (NetFlow v5: 0-255)."),

							Label{Text: "Source name:"},
							left(LineEdit{AssignTo: &leSource, Text: source, MinSize: Size{Width: 200}, MaxSize: Size{Width: 200}}),
							Label{Text: ""},
							hint("Stored in local data and logs only; not sent via NetFlow / IPFIX."),

							Label{Text: ""},
							hint("* required"),
							VSpacer{ColumnSpan: 2},
						},
					},
					{
						AssignTo: &pageIfaces,
						Title:    "Interfaces",
						Layout:   Grid{Columns: 2, Alignment: AlignHNearVNear},
						Children: []Widget{
							Label{Text: "Primary interface:"},
							left(ComboBox{AssignTo: &cbIface, Model: comboItems, CurrentIndex: comboIndex,
								OnCurrentIndexChanged: func() { syncExtra() }}),

							Label{Text: "Additional interfaces:", Alignment: AlignHNearVNear},
							extraList,

							VSpacer{ColumnSpan: 2, Size: 6},

							Label{Text: "Capture engine:"},
							left(ComboBox{AssignTo: &cbEngine, Model: engineNames, CurrentIndex: indexOf(engineIDs, ex.Config.Engine),
								OnCurrentIndexChanged: func() { updateCLI() }}),
							Label{Text: ""},
							hint("Windows built-in: no extra driver, works with security software that blocks WinDivert.\n" +
								"WinDivert driver: also VPN / tunnel adapters (e.g. WireGuard) that the built-in capture does not see."),
							VSpacer{ColumnSpan: 2},
						},
					},
					{
						AssignTo: &pageOptions,
						Title:    "Options",
						Layout:   Grid{Columns: 2, Alignment: AlignHNearVNear},
						Children: []Widget{
							Label{Text: "Startup type:"},
							Composite{
								Layout: HBox{MarginsZero: true, Alignment: AlignHNearVCenter, Spacing: 16},
								Children: []Widget{
									ComboBox{AssignTo: &cbStartup, Model: startupNames, CurrentIndex: indexOf(startupIDs, ex.StartType),
										OnCurrentIndexChanged: func() { updateCLI() }},
									CheckBox{AssignTo: &chkStartNow, Text: "Start the service now", Checked: true},
									HSpacer{},
								},
							},

							Label{Text: "Forward filtering:"},
							left(CheckBox{AssignTo: &chkFwd, Text: "Don't send broadcast / multicast received from other computers",
								Checked: ex.Config.ForwardFilter}),
							Label{Text: ""},
							hint("Avoids the same broadcast being reported by every computer in the network. Still stored locally; DHCP is always sent."),

							VSpacer{ColumnSpan: 2, Size: 6},

							Label{Text: "Install folder:"},
							Label{Text: ex.Paths.InstallDir},
							Label{Text: "Data and logs:"},
							Label{Text: ex.Paths.DataRoot + "   (data kept for 24 h - change in winflowd.ini)"},
							VSpacer{ColumnSpan: 2},
						},
					},
				},
			},

			TextLabel{AssignTo: &status, Text: " ", MinSize: Size{Width: 400}},
			Composite{
				Layout: HBox{MarginsZero: true, Alignment: AlignHNearVCenter},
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

	// Combo boxes as wide as their longest item, not the whole window.
	fitCombo(cbStartup, startupNames)
	fitCombo(cbProto, protocols)
	fitCombo(cbIface, comboItems)
	fitCombo(cbEngine, engineNames)

	// Keep the command line in sync with every option.
	for _, ev := range []*walk.Event{
		leServer.TextChanged(), nePort.ValueChanged(), neSourceID.ValueChanged(), leSource.TextChanged(),
		cbStartup.CurrentIndexChanged(), chkStartNow.CheckedChanged(), chkPurge.CheckedChanged(), chkFwd.CheckedChanged(),
	} {
		ev.Attach(updateCLI)
	}
	for _, cb := range extraChecks {
		if cb != nil {
			cb.CheckedChanged().Attach(updateCLI)
		}
	}

	setAction((uninstallMode || onlyLeftovers) && ex.AnyTrace())
	rbUninstall.SetEnabled(ex.AnyTrace())
	if len(adapters) == 0 {
		status.SetText("No active network interface with an IPv4 address was found.")
	}
	if !isAdmin() {
		status.SetText("Run the setup program as administrator.")
		btnRun.SetEnabled(false)
	}
	updateMode()
	syncExtra()
	leServer.SetFocus()
	mw.Run()
}

// left keeps a widget at its own (max) width, left-aligned in a grid cell;
// a bare widget in a walk Grid is stretched to the full column width.
func left(w Widget) Widget {
	return Composite{
		Layout:   HBox{MarginsZero: true, Alignment: AlignHNearVCenter},
		Children: []Widget{w, HSpacer{}},
	}
}

// fitCombo sets a combo box to the width of its longest item plus the
// drop-down arrow. The text is measured like walk does it (GDI text extent
// with the control's own font), then converted to 1/96 inch units.
func fitCombo(cb *walk.ComboBox, items []string) {
	hwnd := cb.Handle()
	hdc := win.GetDC(hwnd)
	if hdc == 0 {
		return
	}
	defer win.ReleaseDC(hwnd, hdc)
	if f := cb.SendMessage(win.WM_GETFONT, 0, 0); f != 0 {
		old := win.SelectObject(hdc, win.HGDIOBJ(f))
		defer win.SelectObject(hdc, old)
	}
	maxPx := 0
	for _, it := range items {
		u := syscall.StringToUTF16(it)
		var sz win.SIZE
		if win.GetTextExtentPoint32(hdc, &u[0], int32(len(u)-1), &sz) && int(sz.CX) > maxPx {
			maxPx = int(sz.CX)
		}
	}
	dpi := cb.DPI()
	if maxPx <= 0 || dpi <= 0 {
		return
	}
	w := maxPx*96/dpi + 34 // drop-down arrow, borders and padding
	if w > 640 {
		w = 640 // never let a very long adapter name widen the window
	}
	cb.SetMinMaxSize(walk.Size{Width: w}, walk.Size{Width: w})
}

var (
	engineIDs   = []string{"ndis", "windivert"}
	engineNames = []string{"Windows built-in (NDIS) - recommended", "WinDivert driver"}
)
