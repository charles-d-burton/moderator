package tray

import (
	"testing"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

func TestRenderShieldARGB32AllStates(t *testing.T) {
	for _, st := range []statusipc.State{statusipc.StateActive, statusipc.StateConnecting, statusipc.StateInactive} {
		pix := RenderShieldARGB32(st, 32)
		if len(pix) != 32*32*4 {
			t.Fatalf("state %s: expected %d bytes, got %d", st, 32*32*4, len(pix))
		}
		nonTransparent := 0
		for i := 0; i < len(pix); i += 4 {
			if pix[i] > 0 {
				nonTransparent++
			}
		}
		if nonTransparent < 200 {
			t.Errorf("state %s: shield icon has too few opaque pixels (%d)", st, nonTransparent)
		}
	}
}
