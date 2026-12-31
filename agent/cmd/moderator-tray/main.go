package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/charles-d-burton/moderator-agent/internal/agentcfg"
	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
	"github.com/charles-d-burton/moderator-agent/internal/tray"
)

func main() {
	def := agentcfg.Default()
	sockPath := flag.String("status-socket", def.StatusSocketPath, "Read-only Unix socket exposed by moderator-agentd")
	httpAddr := flag.String("status-http", def.StatusHTTPAddr, "Loopback HTTP fallback exposed by moderator-agentd")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	client := statusipc.NewClient(*sockPath, *httpAddr)
	runner := tray.NewRunner(client, logger)
	if err := runner.Run(ctx); err != nil {
		logger.Error("tray exited with error", "err", err)
		os.Exit(1)
	}
}
