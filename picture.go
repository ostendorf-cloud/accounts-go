// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"mime"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"
)

const maxUpload = 5 << 20

var (
	// ErrPictureLarge means the input exceeds the upload byte limit.
	ErrPictureLarge = errors.New("picture too large")
	// ErrPictureMedia means the supplied media type is unsupported.
	ErrPictureMedia = errors.New("unsupported picture type")
)

// Walk chunk boundaries because static decoders may ignore animation chunks.
func staticImage(b []byte, web bool) bool {
	if web {
		if len(b) < 12 || uint64(binary.LittleEndian.Uint32(b[4:])) != uint64(len(b)-8) {
			return false
		}
		b = b[12:]
	} else {
		if len(b) < 8 {
			return false
		}
		b = b[8:]
	}
	for len(b) >= 8 {
		size := uint64(binary.BigEndian.Uint32(b)) + 12
		kind := string(b[4:8])
		if web {
			kind = string(b[:4])
			n := uint64(binary.LittleEndian.Uint32(b[4:]))
			size = 8 + n + n%2
			if kind == "ANIM" || kind == "ANMF" || kind == "VP8X" && (len(b) < 9 || b[8]&2 != 0) {
				return false
			}
		} else if kind == "acTL" || kind == "fcTL" || kind == "fdAT" {
			return false
		}
		if size > uint64(len(b)) {
			return false
		}
		b = b[size:]
	}
	return len(b) == 0
}

func validSize(w, h int) bool {
	return w > 0 && h > 0 && w <= 8192 && h <= 8192 && w <= 16000000/h
}

func picture(media string, r io.Reader) ([]byte, error) {
	typ, _, err := mime.ParseMediaType(media)
	if err != nil {
		return nil, ErrPictureMedia
	}
	var config func(io.Reader) (image.Config, error)
	var decode func(io.Reader) (image.Image, error)
	switch typ {
	case "image/jpeg":
		config, decode = jpeg.DecodeConfig, jpeg.Decode
	case "image/png":
		config, decode = png.DecodeConfig, png.Decode
	case "image/webp":
		config, decode = webp.DecodeConfig, webp.Decode
	default:
		return nil, ErrPictureMedia
	}
	b, err := io.ReadAll(io.LimitReader(r, maxUpload+1))
	if len(b) > maxUpload {
		return nil, ErrPictureLarge
	}
	if err != nil {
		return nil, ErrInvalid
	}
	return normalizePicture(b, typ, config, decode)
}

func normalizePicture(b []byte, typ string, config func(io.Reader) (image.Config, error), decode func(io.Reader) (image.Image, error)) ([]byte, error) {
	cfg, err := config(bytes.NewReader(b))
	if err != nil || !validSize(cfg.Width, cfg.Height) || typ != "image/jpeg" && !staticImage(b, typ == "image/webp") {
		return nil, ErrInvalid
	}
	src, err := decode(bytes.NewReader(b))
	if err != nil {
		return nil, ErrInvalid
	}
	bounds := src.Bounds()
	if bounds.Dx() != cfg.Width || bounds.Dy() != cfg.Height {
		return nil, ErrInvalid
	}
	side := min(bounds.Dx(), bounds.Dy())
	start := bounds.Min.Add(image.Pt((bounds.Dx()-side)/2, (bounds.Dy()-side)/2))
	crop := image.Rectangle{Min: start, Max: start.Add(image.Pt(side, side))}
	dst := image.NewRGBA(image.Rect(0, 0, 256, 256))
	draw.Draw(dst, dst.Bounds(), image.White, image.Point{}, draw.Src)
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, crop, draw.Over, nil)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: 85}); err != nil {
		return nil, err
	}
	if buf.Len() > 262144 {
		return nil, ErrPictureLarge
	}
	return buf.Bytes(), nil
}
