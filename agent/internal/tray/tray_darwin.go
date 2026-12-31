//go:build darwin

package tray

import (
	"context"
	"log/slog"
	"os/exec"
	"time"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

// Runner monitors moderator-agentd on macOS and surfaces state changes via
// macOS Notification Center (osascript) while logging status for MDM menu-bar helpers.
type Runner struct {
	client *statusipc.Client
	logger *slog.Logger
}

func NewRunner(client *statusipc.Client, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{client: client, logger: logger}
}

func (r *Runner) Run(ctx context.Context) error {
	var lastState statusipc.State
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			snap, err := r.client.Fetch(ctx)
			if err != nil {
				snap = statusipc.Snapshot{State: statusipc.StateInactive, Detail: "Moderator service not running"}
			}
			if snap.State != lastState {
				lastState = snap.State
				r.logger.Info("Moderator status changed", "state", snap.State, "detail", snap.Detail)
				_ = exec.Command("osascript", "-e", `display notification "`+snap.Detail+`" with title "Moderator"`).Run()
			}
		}
	}
}
