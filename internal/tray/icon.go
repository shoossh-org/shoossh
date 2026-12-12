package tray

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// The icon is a disc in the state's colour with a white swoosh, the same
// swoosh as the sign-in page, or an exclamation mark when the user must act. It is drawn in code, so there are no image
// files to keep in step.

var kindColours = [...]color.NRGBA{
	KindOK:        {0x2e, 0x9e, 0x5b, 0xff}, // green
	KindBusy:      {0x3b, 0x82, 0xc4, 0xff}, // blue
	KindAttention: {0xd9, 0x48, 0x0f, 0xff}, // orange-red
	KindStopped:   {0x8a, 0x8f, 0x98, 0xff}, // grey
}

// Render draws the icon for kind at size×size pixels.
func Render(kind Kind, size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	bg := kindColours[kind]
	glyph := inSwoosh
	if kind == KindAttention {
		glyph = inExclamation // a tick would say all is well
	}
	const ss = 4 // supersampling per axis, for smooth edges
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var discN, swooshN int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					if math.Hypot(x-0.5, y-0.5) <= 0.48 {
						discN++
						if glyph(x, y) {
							swooshN++
						}
					}
				}
			}
			if discN == 0 {
				continue
			}
			// Blend white over the background in proportion to the swoosh
			// coverage; alpha is the disc coverage.
			t := float64(swooshN) / float64(discN)
			mix := func(c uint8) uint8 { return uint8(math.Round(float64(c)*(1-t) + 255*t)) }
			img.SetNRGBA(px, py, color.NRGBA{
				R: mix(bg.R), G: mix(bg.G), B: mix(bg.B),
				A: uint8(math.Round(255 * float64(discN) / (ss * ss))),
			})
		}
	}
	return img
}

// inExclamation reports whether (x, y) is on an exclamation mark: a bar
// with rounded ends, and a dot.
func inExclamation(x, y float64) bool {
	const top, bottom, halfWidth = 0.24, 0.58, 0.075
	cy := math.Max(top, math.Min(bottom, y))
	return math.Hypot(x-0.5, y-cy) <= halfWidth || math.Hypot(x-0.5, y-0.75) <= 0.08
}

// inSwoosh reports whether (x, y), in unit coordinates, is on the swoosh: a
// quadratic Bézier stroke that thickens from its tail to its tip.
func inSwoosh(x, y float64) bool {
	const steps = 48
	p0 := [2]float64{0.20, 0.55}
	p1 := [2]float64{0.42, 0.88}
	p2 := [2]float64{0.80, 0.27}
	at := func(t float64) (float64, float64) {
		u := 1 - t
		return u*u*p0[0] + 2*u*t*p1[0] + t*t*p2[0], u*u*p0[1] + 2*u*t*p1[1] + t*t*p2[1]
	}
	ax, ay := at(0)
	for i := 1; i <= steps; i++ {
		t := float64(i) / steps
		bx, by := at(t)
		// Distance from the point to segment a-b.
		dx, dy := bx-ax, by-ay
		h := ((x-ax)*dx + (y-ay)*dy) / (dx*dx + dy*dy)
		h = math.Max(0, math.Min(1, h))
		d := math.Hypot(x-(ax+h*dx), y-(ay+h*dy))
		tt := (float64(i-1) + h) / steps
		halfWidth := 0.03 + 0.06*math.Sin(math.Pi*0.5*tt) // thin tail, thick tip
		if tt > 0.9 {
			halfWidth *= (1-tt)/0.1*0.6 + 0.4 // round off the tip
		}
		if d <= halfWidth {
			return true
		}
		ax, ay = bx, by
	}
	return false
}

// PNG returns the icon as a PNG, for Linux trays.
func PNG(kind Kind, size int) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, Render(kind, size)) // can't fail writing to a buffer
	return b.Bytes()
}

// icoSizes are the sizes in an .ico: Windows picks one for the display's
// scale (16 at 100%, 20, 24, 32 at 200%...).
var icoSizes = []int{16, 20, 24, 32, 48}

// ICO returns the icon as a Windows .ico holding several sizes. Each image is
// a 32-bit BGRA DIB with an AND mask, the format every Windows version reads.
func ICO(kind Kind) []byte {
	var images [][]byte
	for _, size := range icoSizes {
		images = append(images, dib(Render(kind, size)))
	}
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, [3]uint16{0, 1, uint16(len(images))}) // ICONDIR: reserved, type icon, count
	offset := 6 + 16*len(images)
	for i, size := range icoSizes {
		_ = binary.Write(&b, le, struct {
			W, H, Colours, Reserved uint8
			Planes, BitCount        uint16
			Size, Offset            uint32
		}{uint8(size), uint8(size), 0, 0, 1, 32, uint32(len(images[i])), uint32(offset)})
		offset += len(images[i])
	}
	for _, img := range images {
		b.Write(img)
	}
	return b.Bytes()
}

// dib encodes img as an icon DIB: a BITMAPINFOHEADER with double height (XOR
// image plus AND mask), BGRA rows bottom-up, then the 1-bit mask.
func dib(img *image.NRGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	maskStride := ((w + 31) / 32) * 4
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, struct {
		Size                  uint32
		Width, Height         int32
		Planes, BitCount      uint16
		Compression, ImgSize  uint32
		XPPM, YPPM            int32
		ClrUsed, ClrImportant uint32
	}{40, int32(w), int32(2 * h), 1, 32, 0, uint32(w*h*4 + maskStride*h), 0, 0, 0, 0})
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	for y := h - 1; y >= 0; y-- {
		row := make([]byte, maskStride)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8) // transparent
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}
