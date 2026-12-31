//go:build linux

package tray

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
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
			State:  statusipc.StateInactive,
			Detail: "Moderator service is not running",
		}
	}
	prev := r.current()
	r.snap.Store(&snap)

	if prev.State != snap.State || prev.Detail != snap.Detail || prev.TunnelIP != snap.TunnelIP || prev.StudentEmail != snap.StudentEmail {
		r.pushUpdate(snap)
	}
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
	desc := snap.Detail
	if snap.StudentEmail != "" {
		desc = fmt.Sprintf("%s • %s", snap.Detail, snap.StudentEmail)
	}
	return sniToolTip{
		IconPixmap:  r.pixmaps[snap.State],
		Title:       "Moderator — " + stateLabel(snap.State),
		Description: desc,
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

func (m *dbusMenuObject) buildItems() []dbusMenuItem {
	snap := m.runner.current()
	items := []dbusMenuItem{
		{
			ID: 1,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant("Moderator: " + stateLabel(snap.State)),
				"enabled": dbus.MakeVariant(false),
				"visible": dbus.MakeVariant(true),
			},
		},
	}
	if snap.Detail != "" {
		items = append(items, dbusMenuItem{
			ID: 2,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant(snap.Detail),
				"enabled": dbus.MakeVariant(false),
				"visible": dbus.MakeVariant(true),
			},
		})
	}
	if snap.StudentEmail != "" {
		items = append(items, dbusMenuItem{
			ID: 3,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant("Student: " + snap.StudentEmail),
				"enabled": dbus.MakeVariant(false),
				"visible": dbus.MakeVariant(true),
			},
		})
	}
	if snap.TunnelIP != "" {
		items = append(items, dbusMenuItem{
			ID: 4,
			Properties: map[string]dbus.Variant{
				"label":   dbus.MakeVariant("Tunnel: " + snap.TunnelIP + " (" + snap.InterfaceName + ")"),
				"enabled": dbus.MakeVariant(false),
				"visible": dbus.MakeVariant(true),
			},
		})
	}
	if snap.PortalURL != "" {
		items = append(items,
			dbusMenuItem{
				ID: 5,
				Properties: map[string]dbus.Variant{
					"type":    dbus.MakeVariant("separator"),
					"visible": dbus.MakeVariant(true),
				},
			},
			dbusMenuItem{
				ID: 6,
				Properties: map[string]dbus.Variant{
					"label":   dbus.MakeVariant("Open School Portal"),
					"enabled": dbus.MakeVariant(true),
					"visible": dbus.MakeVariant(true),
				},
			},
		)
	}
	return items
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
	if id == 6 && eventID == "clicked" {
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
