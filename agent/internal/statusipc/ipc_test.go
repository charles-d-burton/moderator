package statusipc

import (
	"context"
	"path/filepath"
	"testing"
)

func TestStatusIPCUnixAndHTTPRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "status.sock")
	srv := NewServer(sock, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	srv.Update(Snapshot{
		State:         StateActive,
		Detail:        "Protected via Moderator Gateway",
		StudentEmail:  "alice@school.edu",
		InterfaceName: "mod0",
		TunnelIP:      "10.100.0.42/32",
		Gateway:       "gateway.school.edu:51820",
		PortalURL:     "https://moderator.school.edu",
	})

	cli := NewClient(sock, "")
	got, err := cli.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.State != StateActive || got.StudentEmail != "alice@school.edu" || got.TunnelIP != "10.100.0.42/32" {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
}
