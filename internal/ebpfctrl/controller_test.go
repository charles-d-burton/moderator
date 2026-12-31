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
	for _, mapName := range []string{"blocked_ips", "bypass_ips", "config_map", "stats_map", "events"} {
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
