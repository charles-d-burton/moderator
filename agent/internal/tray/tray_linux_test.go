//go:build linux

package tray

import (
	"strings"
	"testing"
	"time"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

func TestBuildMenuItemsIncludesActiveConfigState(t *testing.T) {
	items := buildMenuItems(statusipc.Snapshot{
		State:         statusipc.StateActive,
		ConfigState:   "Enrolled & Active",
		ConfigPath:    "/etc/moderator-agent/agent.yaml",
		Detail:        "Protected via Moderator Gateway",
		StudentEmail:  "alice@school.local",
		StudentName:   "Alice Smith",
		InterfaceName: "mod0",
		TunnelIP:      "10.100.0.12/32",
		TunnelIP6:     "fd00:100::0:12/128",
		DNSServer:     "10.100.0.1",
		DNSServer6:    "fd00:100::1",
		Gateway:       "mesick-server:51820",
		PortalURL:     "http://mesick-server:9090",
		RoutesManaged: true,
		CAInstalled:   true,
		MTU:           1420,
		LastHandshake: time.Now().Add(-15 * time.Second),
		TxBytes:       2 * 1024 * 1024,
		RxBytes:       12 * 1024 * 1024,
		HeartbeatOK:   true,
		LastHeartbeat: time.Now().Add(-5 * time.Second),
	})

	var labels []string
	for _, it := range items {
		if v, ok := it.Properties["label"]; ok {
			if s, ok := v.Value().(string); ok {
				labels = append(labels, s)
			}
		}
	}
	joined := strings.Join(labels, "\n")
	for _, want := range []string{
		"Config: Enrolled & Active",
		"Dual-Stack IPv4+IPv6",
		"Tunnel IPv4: 10.100.0.12/32",
		"Tunnel IPv6: fd00:100::0:12/128",
		"DNS Filter: 10.100.0.1, fd00:100::1",
		"Routes: Managed (0.0.0.0/1, ::/1)",
		"School Root CA: Installed & Trusted",
		"Traffic: ↑ 2.0 MB   ↓ 12.0 MB",
		"Portal Sync: Healthy",
		"Open School Portal (http://mesick-server:9090)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected menu to contain %q, got:\n%s", want, joined)
		}
	}
}
