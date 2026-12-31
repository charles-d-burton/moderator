package tray

import (
	"math"

	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
)

// RenderShieldARGB32 generates a crisp, anti-aliased size×size ARGB32
// (big-endian network byte order: A, R, G, B) Moderator shield icon for D-Bus
// StatusNotifierItem IconPixmap, color-coded by protection state:
//   - active:     emerald green (#10b981) + cyan highlight
//   - connecting: amber (#f59e0b)
//   - inactive:   red (#ef4444)
func RenderShieldARGB32(state statusipc.State, size int) []byte {
	if size <= 0 {
		size = 32
	}
	pix := make([]byte, size*size*4)

	var rFill, gFill, bFill uint8
	var rDot, gDot, bDot uint8
	switch state {
	case statusipc.StateActive:
		rFill, gFill, bFill = 0x06, 0xb6, 0xd4 // cyan shield
		rDot, gDot, bDot = 0x10, 0xb9, 0x81    // emerald active indicator
	case statusipc.StateConnecting:
		rFill, gFill, bFill = 0x38, 0x4b, 0x66 // slate shield
		rDot, gDot, bDot = 0xf5, 0x9e, 0x0b    // amber connecting indicator
	default:
		rFill, gFill, bFill = 0x47, 0x55, 0x69 // muted slate shield
		rDot, gDot, bDot = 0xef, 0x44, 0x44    // red inactive alert
	}

	cx := float64(size-1) / 2.0
	for y := range size {
		ny := float64(y) / float64(size-1) // 0.0 (top) .. 1.0 (bottom)
		for x := range size {
			nx := (float64(x) - cx) / (float64(size) * 0.44)
			ax := math.Abs(nx)

			// Shield silhouette: slightly arched top, vertical sides to ny=0.52,
			// tapering smoothly to a point at ny=0.92.
			topEdge := 0.08 + 0.05*ax*ax
			var halfWidth float64
			if ny < 0.52 {
				halfWidth = 0.92
			} else {
				t := (ny - 0.52) / 0.40
				if t > 1 {
					halfWidth = 0
				} else {
					halfWidth = 0.92 * (1.0 - t*t)
				}
			}

			var a, r, g, b uint8
			if ny >= topEdge && ny <= 0.92 && ax <= halfWidth {
				// Inner navy shield core vs crisp colored border.
				border := ny < topEdge+0.10 || ax > halfWidth-0.15 || (ny > 0.52 && ax > halfWidth-0.18)
				if border {
					a, r, g, b = 0xff, rFill, gFill, bFill
				} else {
					a, r, g, b = 0xff, 0x0f, 0x17, 0x2a
				}

				// Center status indicator circle inside the shield.
				dx := float64(x) - cx
				dy := float64(y) - float64(size)*0.47
				dist := math.Hypot(dx, dy)
				rad := float64(size) * 0.20
				if dist <= rad {
					a, r, g, b = 0xff, rDot, gDot, bDot
				} else if dist <= rad+1.2 {
					// Subtle white ring around status indicator.
					a, r, g, b = 0xff, 0xf8, 0xfa, 0xfc
				}
			}

			off := (y*size + x) * 4
			pix[off+0] = a
			pix[off+1] = r
			pix[off+2] = g
			pix[off+3] = b
		}
	}
	return pix
}
