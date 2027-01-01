package ebpfctrl

import (
	"context"
	"testing"

	"github.com/charles-d-burton/moderator/internal/config"
)

func TestEmbeddedBPFELFSpec(t *testing.T) {
	spec, err := LoadSpec()
	if err != nil {
		t.Fatalf("LoadSpec failed: %v", err)
	}

	for _, progName := range []string{"xdp_moderator_filter", "tc_moderator_redirect"} {
		if _, ok := spec.Programs[progName]; !ok {
			t.Errorf("missing expected eBPF program %q in compiled ELF", progName)
		}
	}
	for _, mapName := range []string{"blocked_ips", "blocked_ips6", "bypass_ips", "bypass_ips6", "port_rules", "config_map", "stats_map", "events"} {
		if _, ok := spec.Maps[mapName]; !ok {
			t.Errorf("missing expected eBPF map %q in compiled ELF", mapName)
		}
	}
}

func TestControllerDisabledGracefulStart(t *testing.T) {
	ctrl := New(config.EBPFConfig{Enabled: false, Interface: "lo"}, nil)
	defer ctrl.Close()

	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("Start with Enabled=false should succeed, got: %v", err)
	}
	st := ctrl.Stats()
	if st.Active {
		t.Fatalf("expected Active=false when disabled")
	}
}

func TestLocalHostIPv4sExcludesLoopback(t *testing.T) {
	ips := localHostIPv4s()
	for _, ip := range ips {
		if ip.IsLoopback() || ip.To4() == nil {
			t.Errorf("unexpected non-IPv4 or loopback address: %v", ip)
		}
	}
}

func TestDetectGatewayInterfaceAutoAndExplicit(t *testing.T) {
	// Explicit default-route interface should be recognized cleanly without error.
	if def := defaultRouteInterface(); def != "" {
		name, single, err := DetectGatewayInterface(def)
		if err != nil {
			t.Fatalf("DetectGatewayInterface(%q) err: %v", def, err)
		}
		if name != def || !single {
			t.Errorf("expected explicit default-route iface %q to report singleNIC=true, got name=%q single=%v", def, name, single)
		}
	}

	// Auto mode should succeed whenever at least one active IPv4 NIC exists.
	if len(activePhysicalIPv4Interfaces()) > 0 {
		name, _, err := DetectGatewayInterface("auto")
		if err != nil || name == "" {
			t.Fatalf("DetectGatewayInterface(auto) failed: name=%q err=%v", name, err)
		}
	}
}
