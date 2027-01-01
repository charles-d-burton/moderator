//go:build windows

package tray

import (
	"context"
	"fmt"
	"log/slog"
	"syscall"
	"time"
	"unsafe"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

const (
	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002
	nifIcon   = 0x00000002
	nifTip    = 0x00000004
	idiShield = 32518 // IDI_SHIELD built-in Windows shield icon
)

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
}

// Runner renders a native Win32 system-tray shield icon using Shell_NotifyIconW (zero CGo).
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
	shell32 := syscall.NewLazyDLL("shell32.dll")
	user32 := syscall.NewLazyDLL("user32.dll")
	shellNotify := shell32.NewProc("Shell_NotifyIconW")
	loadIcon := user32.NewProc("LoadIconW")

	hIcon, _, _ := loadIcon.Call(0, uintptr(idiShield))
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.UID = 1
	nid.UFlags = nifIcon | nifTip
	nid.HIcon = hIcon
	setTip(&nid, "Moderator — Connecting...")
	_, _, _ = shellNotify.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	defer shellNotify.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			snap, err := r.client.Fetch(ctx)
			if err != nil {
				setTip(&nid, "Moderator — Inactive (service not running)")
			} else {
				tip := fmt.Sprintf("Moderator — %s | %s", snap.State, snap.ConfigState)
				if snap.TunnelIP != "" {
					tip += " | " + snap.TunnelIP
				}
				if snap.Gateway != "" {
					tip += " -> " + snap.Gateway
				}
				setTip(&nid, tip)
			}
			_, _, _ = shellNotify.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
		}
	}
}

func setTip(nid *notifyIconDataW, s string) {
	u16, _ := syscall.UTF16FromString(s)
	n := min(len(u16), len(nid.SzTip)-1)
	for i := range nid.SzTip {
		nid.SzTip[i] = 0
	}
	copy(nid.SzTip[:n], u16[:n])
}
