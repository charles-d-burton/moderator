//go:build linux

package tray

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

const (
	sniPath      = dbus.ObjectPath("/StatusNotifierItem")
	sniInterface = "org.kde.StatusNotifierItem"
	menuPath     = dbus.ObjectPath("/MenuBar")
	menuIface    = "com.canonical.dbusmenu"

	watcherBus   = "org.kde.StatusNotifierWatcher"
	watcherPath  = dbus.ObjectPath("/StatusNotifierWatcher")
	watcherIface = "org.kde.StatusNotifierWatcher"
)

// sniPixmap matches D-Bus signature (iiay) for StatusNotifierItem IconPixmap.
type sniPixmap struct {
	Width  int32
	Height int32
	Pixels []byte
}

// sniToolTip matches D-Bus signature (sa(iiay)ss) for StatusNotifierItem ToolTip.
type sniToolTip struct {
	IconName    string
	IconPixmap  []sniPixmap
	Title       string
	Description string
}

// dbusMenuItem matches D-Bus signature (ia{sv}av) for com.canonical.dbusmenu GetLayout.
type dbusMenuItem struct {
	ID         int32
	Properties map[string]dbus.Variant
	Children   []dbus.Variant
}

// dbusMenuProps matches D-Bus signature (ia{sv}) for GetGroupProperties.
type dbusMenuProps struct {
	ID         int32
	Properties map[string]dbus.Variant
}

// Runner exposes a native D-Bus StatusNotifierItem + DBusMenu status-bar icon
// that works out-of-the-box on Ubuntu (AppIndicator), GNOME (AppIndicator/SNI),
// KDE Plasma (X11 & Wayland), and System76 COSMIC (Wayland cosmic-panel).
// Zero CGo, zero GTK/Qt runtime dependencies, zero mutexes.
type Runner struct {
	client       *statusipc.Client
	logger       *slog.Logger
	pollInterval time.Duration

	snap     atomic.Pointer[statusipc.Snapshot]
	revision atomic.Uint32

	conn     *dbus.Conn
	busName  string
	sniProps *prop.Properties
	pixmaps  map[statusipc.State][]sniPixmap
}

func NewRunner(client *statusipc.Client, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	r := &Runner{
		client:       client,
		logger:       logger,
		pollInterval: 2 * time.Second,
		pixmaps: map[statusipc.State][]sniPixmap{
			statusipc.StateActive: {
				{Width: 24, Height: 24, Pixels: RenderShieldARGB32(statusipc.StateActive, 24)},
				{Width: 48, Height: 48, Pixels: RenderShieldARGB32(statusipc.StateActive, 48)},
			},
			statusipc.StateConnecting: {
				{Width: 24, Height: 24, Pixels: RenderShieldARGB32(statusipc.StateConnecting, 24)},
				{Width: 48, Height: 48, Pixels: RenderShieldARGB32(statusipc.StateConnecting, 48)},
			},
			statusipc.StateInactive: {
				{Width: 24, Height: 24, Pixels: RenderShieldARGB32(statusipc.StateInactive, 24)},
				{Width: 48, Height: 48, Pixels: RenderShieldARGB32(statusipc.StateInactive, 48)},
			},
		},
	}
	r.snap.Store(&statusipc.Snapshot{
		State:  statusipc.StateConnecting,
		Detail: "Connecting to Moderator service...",
	})
	r.revision.Store(1)
	return r
}

func (r *Runner) Run(ctx context.Context) error {
	conn, err := dbus.SessionBus()
	if err != nil {
		return fmt.Errorf("connect D-Bus session bus: %w", err)
	}
	r.conn = conn
	defer conn.Close()

	r.busName = fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())
	reply, err := conn.RequestName(r.busName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		// Fall back to unique connection name if PID bus name already taken.
		r.busName = conn.Names()[0]
	}

	// Export org.kde.StatusNotifierItem at /StatusNotifierItem
	item := &sniObject{runner: r}
	if err := conn.Export(item, sniPath, sniInterface); err != nil {
		return fmt.Errorf("export StatusNotifierItem: %w", err)
	}
	propsSpec := map[string]map[string]*prop.Prop{
		sniInterface: {
			"Category":                {Value: "SystemServices", Writable: false, Emit: prop.EmitConst},
			"Id":                      {Value: "moderator-agent", Writable: false, Emit: prop.EmitConst},
			"Title":                   {Value: "Moderator", Writable: false, Emit: prop.EmitTrue},
			"Status":                  {Value: "Active", Writable: false, Emit: prop.EmitTrue},
			"WindowId":                {Value: int32(0), Writable: false, Emit: prop.EmitConst},
			"IconName":                {Value: "", Writable: false, Emit: prop.EmitTrue},
			"IconThemePath":           {Value: "", Writable: false, Emit: prop.EmitConst},
			"IconPixmap":              {Value: r.pixmaps[statusipc.StateConnecting], Writable: false, Emit: prop.EmitTrue},
			"IconAccessibleDesc":      {Value: "Moderator", Writable: false, Emit: prop.EmitConst},
			"OverlayIconName":         {Value: "", Writable: false, Emit: prop.EmitConst},
			"OverlayIconPixmap":       {Value: []sniPixmap{}, Writable: false, Emit: prop.EmitConst},
			"AttentionIconName":       {Value: "", Writable: false, Emit: prop.EmitConst},
			"AttentionIconPixmap":     {Value: []sniPixmap{}, Writable: false, Emit: prop.EmitConst},
			"AttentionMovieName":      {Value: "", Writable: false, Emit: prop.EmitConst},
			"AttentionAccessibleDesc": {Value: "", Writable: false, Emit: prop.EmitConst},
			"ItemIsMenu":              {Value: true, Writable: false, Emit: prop.EmitConst},
			"Menu":                    {Value: menuPath, Writable: false, Emit: prop.EmitConst},
			"ToolTip":                 {Value: r.buildToolTip(r.current()), Writable: false, Emit: prop.EmitTrue},
		},
	}
	sniProps, err := prop.Export(conn, sniPath, propsSpec)
	if err != nil {
		return fmt.Errorf("export SNI properties: %w", err)
	}
	r.sniProps = sniProps

	sniIntro := &introspect.Node{
		Name: string(sniPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name:       sniInterface,
				Methods:    introspect.Methods(item),
				Properties: sniProps.Introspection(sniInterface),
				Signals: []introspect.Signal{
					{Name: "NewTitle"},
					{Name: "NewIcon"},
					{Name: "NewToolTip"},
					{Name: "NewStatus", Args: []introspect.Arg{{Name: "status", Type: "s"}}},
				},
			},
		},
	}
	_ = conn.Export(introspect.NewIntrospectable(sniIntro), sniPath, "org.freedesktop.DBus.Introspectable")

	// Export com.canonical.dbusmenu at /MenuBar (required by Ubuntu, GNOME AppIndicator, KDE, COSMIC)
	menu := &dbusMenuObject{runner: r}
	if err := conn.Export(menu, menuPath, menuIface); err != nil {
		return fmt.Errorf("export DBusMenu: %w", err)
	}
	menuProps, err := prop.Export(conn, menuPath, map[string]map[string]*prop.Prop{
		menuIface: {
			"Version":       {Value: uint32(3), Writable: false, Emit: prop.EmitConst},
			"TextDirection": {Value: "ltr", Writable: false, Emit: prop.EmitConst},
			"Status":        {Value: "normal", Writable: false, Emit: prop.EmitConst},
			"IconThemePath": {Value: []string{}, Writable: false, Emit: prop.EmitConst},
		},
	})
	if err != nil {
		return fmt.Errorf("export DBusMenu properties: %w", err)
	}
	menuIntro := &introspect.Node{
		Name: string(menuPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name:       menuIface,
				Methods:    introspect.Methods(menu),
				Properties: menuProps.Introspection(menuIface),
				Signals: []introspect.Signal{
					{Name: "LayoutUpdated", Args: []introspect.Arg{{Name: "revision", Type: "u"}, {Name: "parent", Type: "i"}}},
					{Name: "ItemsPropertiesUpdated"},
				},
			},
		},
	}
	_ = conn.Export(introspect.NewIntrospectable(menuIntro), menuPath, "org.freedesktop.DBus.Introspectable")

	// Register with desktop StatusNotifierWatcher (Ubuntu/GNOME/KDE/COSMIC).
	registered := r.registerWatcher()

	// Watch for StatusNotifierWatcher restarts (e.g. gnome-shell, plasmashell, cosmic-panel/status-area enabled).
	_ = conn.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, watcherBus),
	)
	sigCh := make(chan *dbus.Signal, 8)
	conn.Signal(sigCh)

	r.logger.Info("Linux StatusNotifierItem tray running (Ubuntu/GNOME/KDE/COSMIC)", "bus", r.busName, "watcher_registered", registered)

	// Poll moderator-agentd status and push live updates to the desktop tray icon.
	r.pollOnce(ctx)
	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case sig := <-sigCh:
			if sig != nil && len(sig.Body) >= 3 {
				if newOwner, ok := sig.Body[2].(string); ok && newOwner != "" {
					r.logger.Info("StatusNotifierWatcher appeared; re-registering tray icon")
					registered = r.registerWatcher()
				}
			}
		case <-ticker.C:
			if !registered {
				registered = r.registerWatcher()
			}
			r.pollOnce(ctx)
		}
	}
}

func (r *Runner) registerWatcher() bool {
	obj := r.conn.Object(watcherBus, watcherPath)
	if err := obj.Call(watcherIface+".RegisterStatusNotifierItem", 0, r.busName).Err; err != nil {
		return false
	}
	r.logger.Info("registered tray icon with StatusNotifierWatcher", "bus", r.busName)
	return true
}

func (r *Runner) pollOnce(ctx context.Context) {
	snap, err := r.client.Fetch(ctx)
	if err != nil {
		snap = statusipc.Snapshot{
			State:       statusipc.StateInactive,
			ConfigState: "Service Stopped",
			Detail:      "Moderator background service is not running",
		}
	}
	prev := r.current()
	r.snap.Store(&snap)

	if snapChanged(prev, snap) {
		r.pushUpdate(snap)
	}
}

func snapChanged(a, b statusipc.Snapshot) bool {
	return a.State != b.State ||
		a.ConfigState != b.ConfigState ||
		a.Detail != b.Detail ||
		a.TunnelIP != b.TunnelIP ||
		a.TunnelIP6 != b.TunnelIP6 ||
		a.DNSServer != b.DNSServer ||
		a.DNSServer6 != b.DNSServer6 ||
		a.Gateway != b.Gateway ||
		a.StudentEmail != b.StudentEmail ||
		a.RoutesManaged != b.RoutesManaged ||
		a.CAInstalled != b.CAInstalled ||
		a.HeartbeatOK != b.HeartbeatOK ||
		a.LastError != b.LastError ||
		!a.LastHandshake.Equal(b.LastHandshake) ||
		(a.TxBytes/65536) != (b.TxBytes/65536) ||
		(a.RxBytes/65536) != (b.RxBytes/65536)
}

func (r *Runner) pushUpdate(snap statusipc.Snapshot) {
	pix := r.pixmaps[snap.State]
	if len(pix) == 0 {
		pix = r.pixmaps[statusipc.StateInactive]
	}
	r.sniProps.SetMust(sniInterface, "IconPixmap", pix)
	r.sniProps.SetMust(sniInterface, "ToolTip", r.buildToolTip(snap))
	r.sniProps.SetMust(sniInterface, "Title", fmt.Sprintf("Moderator (%s)", stateLabel(snap.State)))

	_ = r.conn.Emit(sniPath, sniInterface+".NewIcon")
	_ = r.conn.Emit(sniPath, sniInterface+".NewToolTip")
	_ = r.conn.Emit(sniPath, sniInterface+".NewTitle")

	rev := r.revision.Add(1)
	_ = r.conn.Emit(menuPath, menuIface+".LayoutUpdated", rev, int32(0))
}

func (r *Runner) current() statusipc.Snapshot {
	if p := r.snap.Load(); p != nil {
		return *p
	}
	return statusipc.Snapshot{State: statusipc.StateInactive}
}

func (r *Runner) buildToolTip(snap statusipc.Snapshot) sniToolTip {
	var parts []string
	if snap.ConfigState != "" {
		parts = append(parts, snap.ConfigState)
	}
	if snap.Detail != "" {
		parts = append(parts, snap.Detail)
	}
	if snap.StudentEmail != "" {
		parts = append(parts, snap.StudentEmail)
	}
	if snap.TunnelIP != "" {
		parts = append(parts, snap.TunnelIP)
	}
	if snap.Gateway != "" {
		parts = append(parts, "→ "+snap.Gateway)
	}
	return sniToolTip{
		IconPixmap:  r.pixmaps[snap.State],
		Title:       "Moderator — " + stateLabel(snap.State),
		Description: strings.Join(parts, " • "),
	}
}

func stateLabel(st statusipc.State) string {
	switch st {
	case statusipc.StateActive:
		return "Active (Protected)"
	case statusipc.StateConnecting:
		return "Connecting…"
	default:
		return "Inactive"
	}
}

// ---------------------------------------------------------------------------
// D-Bus StatusNotifierItem Methods
// ---------------------------------------------------------------------------

type sniObject struct {
	runner *Runner
}

func (s *sniObject) Activate(x, y int32) *dbus.Error          { return nil }
func (s *sniObject) SecondaryActivate(x, y int32) *dbus.Error { return nil }
func (s *sniObject) ContextMenu(x, y int32) *dbus.Error       { return nil }
func (s *sniObject) Scroll(delta int32, orient string) *dbus.Error {
	return nil
}

// ---------------------------------------------------------------------------
// D-Bus com.canonical.dbusmenu Methods (Ubuntu / GNOME / KDE / COSMIC)
// ---------------------------------------------------------------------------

type dbusMenuObject struct {
	runner *Runner
}

const openPortalItemID int32 = 99

func (m *dbusMenuObject) buildItems() []dbusMenuItem {
	return buildMenuItems(m.runner.current())
}

func buildMenuItems(snap statusipc.Snapshot) []dbusMenuItem {
	var items []dbusMenuItem
	nextID := int32(1)
	addInfo := func(label string) {
		items = append(items, dbusMenuItem{
			ID: nextID,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant(label),
				"enabled": dbus.MakeVariant(false),
				"visible": dbus.MakeVariant(true),
			},
		})
		nextID++
	}
	addSep := func() {
		items = append(items, dbusMenuItem{
			ID: nextID,
			Properties: map[string]dbus.Variant{
				"type":    dbus.MakeVariant("separator"),
				"visible": dbus.MakeVariant(true),
			},
		})
		nextID++
	}

	// Primary live status header
	addInfo("Status: " + stateLabel(snap.State))
	if snap.Detail != "" {
		addInfo(snap.Detail)
	}
	if snap.LastError != "" {
		addInfo("Last Error: " + snap.LastError)
	}

	// Active Configuration section
	addSep()
	cfgState := snap.ConfigState
	if cfgState == "" {
		if snap.TunnelIP != "" && snap.Gateway != "" {
			cfgState = "Enrolled"
		} else {
			cfgState = "Not Enrolled"
		}
	}
	addInfo("Config: " + cfgState)
	if snap.StudentEmail != "" {
		stu := snap.StudentEmail
		if snap.StudentName != "" {
			stu = fmt.Sprintf("%s (%s)", snap.StudentName, snap.StudentEmail)
		}
		addInfo("Student: " + stu)
	}
	if snap.InterfaceName != "" {
		stack := "IPv4"
		if snap.TunnelIP6 != "" {
			stack = "Dual-Stack IPv4+IPv6"
		}
		if snap.MTU > 0 {
			addInfo(fmt.Sprintf("Interface: %s (MTU %d, %s)", snap.InterfaceName, snap.MTU, stack))
		} else {
			addInfo(fmt.Sprintf("Interface: %s (%s)", snap.InterfaceName, stack))
		}
	}
	if snap.TunnelIP != "" {
		addInfo("Tunnel IPv4: " + snap.TunnelIP)
	}
	if snap.TunnelIP6 != "" {
		addInfo("Tunnel IPv6: " + snap.TunnelIP6)
	}
	if snap.DNSServer != "" || snap.DNSServer6 != "" {
		var dnsParts []string
		if snap.DNSServer != "" {
			dnsParts = append(dnsParts, snap.DNSServer)
		}
		if snap.DNSServer6 != "" {
			dnsParts = append(dnsParts, snap.DNSServer6)
		}
		addInfo("DNS Filter: " + strings.Join(dnsParts, ", "))
	}
	if snap.Gateway != "" {
		addInfo("Gateway: " + snap.Gateway)
	}
	if snap.InterfaceName != "" {
		routeMode := "Manual"
		if snap.RoutesManaged {
			if snap.TunnelIP6 != "" {
				routeMode = "Managed (0.0.0.0/1, ::/1)"
			} else {
				routeMode = "Managed (0.0.0.0/1)"
			}
		}
		addInfo("Routes: " + routeMode)
	}
	caStatus := "Not Installed"
	if snap.CAInstalled {
		caStatus = "Installed & Trusted"
	}
	addInfo("School Root CA: " + caStatus)
	if snap.ConfigPath != "" {
		addInfo("Config File: " + snap.ConfigPath)
	}

	// Live Tunnel Telemetry section
	if snap.TunnelIP != "" || !snap.LastHandshake.IsZero() || snap.TxBytes > 0 || snap.RxBytes > 0 {
		addSep()
		if !snap.LastHandshake.IsZero() {
			addInfo("Handshake: " + formatAge(time.Since(snap.LastHandshake)) + " ago")
		} else {
			addInfo("Handshake: Waiting for gateway…")
		}
		addInfo(fmt.Sprintf("Traffic: ↑ %s   ↓ %s", formatBytes(snap.TxBytes), formatBytes(snap.RxBytes)))
		if !snap.LastHeartbeat.IsZero() {
			hb := "Healthy (" + formatAge(time.Since(snap.LastHeartbeat)) + " ago)"
			if !snap.HeartbeatOK {
				hb = "Unreachable"
			}
			addInfo("Portal Sync: " + hb)
		}
	}

	// Interactive Portal action
	if snap.PortalURL != "" {
		addSep()
		items = append(items, dbusMenuItem{
			ID: openPortalItemID,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant("Open School Portal (" + snap.PortalURL + ")"),
				"enabled": dbus.MakeVariant(true),
				"visible": dbus.MakeVariant(true),
			},
		})
	}
	return items
}

func formatBytes(b uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

func (m *dbusMenuObject) GetLayout(parentID int32, recursionDepth int32, propertyNames []string) (uint32, dbusMenuItem, *dbus.Error) {
	rev := m.runner.revision.Load()
	items := m.buildItems()
	if parentID != 0 {
		for _, it := range items {
			if it.ID == parentID {
				return rev, it, nil
			}
		}
	}
	children := make([]dbus.Variant, 0, len(items))
	for _, it := range items {
		children = append(children, dbus.MakeVariant(it))
	}
	root := dbusMenuItem{
		ID: 0,
		Properties: map[string]dbus.Variant{
			"children-display": dbus.MakeVariant("submenu"),
		},
		Children: children,
	}
	return rev, root, nil
}

func (m *dbusMenuObject) GetGroupProperties(ids []int32, propertyNames []string) ([]dbusMenuProps, *dbus.Error) {
	items := m.buildItems()
	out := make([]dbusMenuProps, 0, len(items))
	wantAll := len(ids) == 0
	for _, it := range items {
		if wantAll || containsID(ids, it.ID) {
			out = append(out, dbusMenuProps{ID: it.ID, Properties: it.Properties})
		}
	}
	return out, nil
}

func (m *dbusMenuObject) GetProperty(id int32, name string) (dbus.Variant, *dbus.Error) {
	for _, it := range m.buildItems() {
		if it.ID == id {
			if v, ok := it.Properties[name]; ok {
				return v, nil
			}
		}
	}
	return dbus.MakeVariant(""), nil
}

func (m *dbusMenuObject) AboutToShow(id int32) (bool, *dbus.Error) {
	return false, nil
}

func (m *dbusMenuObject) Event(id int32, eventID string, data dbus.Variant, timestamp uint32) *dbus.Error {
	if id == openPortalItemID && eventID == "clicked" {
		if url := m.runner.current().PortalURL; url != "" {
			_ = exec.Command("xdg-open", url).Start()
		}
	}
	return nil
}

type dbusMenuEvent struct {
	ID        int32
	EventID   string
	Data      dbus.Variant
	Timestamp uint32
}

func (m *dbusMenuObject) EventGroup(events []dbusMenuEvent) ([]int32, *dbus.Error) {
	for _, ev := range events {
		_ = m.Event(ev.ID, ev.EventID, ev.Data, ev.Timestamp)
	}
	return []int32{}, nil
}

func containsID(ids []int32, target int32) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}
