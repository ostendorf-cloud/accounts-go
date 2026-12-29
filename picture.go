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

	"github.com/google/uuid"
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

// Count start-of-scan markers outside length-delimited JPEG segments.
func boundedJPEG(b []byte) bool {
	const maxScans = 32
	if !bytes.HasPrefix(b, []byte{0xff, 0xd8}) {
		return false
	}
	b = b[2:]
	scans := 0
	inScan := false
	for len(b) > 0 {
		if inScan {
			i := bytes.IndexByte(b, 0xff)
			if i < 0 {
				return false
			}
			b = b[i:]
		}
		if b[0] != 0xff {
			return false
		}
		for len(b) > 0 && b[0] == 0xff {
			b = b[1:]
		}
		if len(b) == 0 {
			return false
		}
		marker := b[0]
		b = b[1:]
		switch {
		case marker == 0xd9:
			return scans > 0
		case marker == 0 || marker >= 0xd0 && marker <= 0xd7:
			// Stuffed bytes and restart markers stay within the scan.
			if !inScan {
				return false
			}
			continue
		case marker < 0xc0 || marker == 0xd8:
			return false
		}
		if len(b) < 2 {
			return false
		}
		size := int(binary.BigEndian.Uint16(b))
		if size < 2 || size > len(b) {
			return false
		}
		b = b[size:]
		inScan = marker == 0xda
		if inScan {
			scans++
			if scans > maxScans {
				return false
			}
		}
	}
	return false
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

func validPictureStructure(b []byte, typ string) bool {
	if typ == "image/jpeg" {
		return boundedJPEG(b)
	}
	return staticImage(b, typ == "image/webp")
}

func normalizePicture(b []byte, typ string, config func(io.Reader) (image.Config, error), decode func(io.Reader) (image.Image, error)) ([]byte, error) {
	cfg, err := config(bytes.NewReader(b))
	if err != nil || !validSize(cfg.Width, cfg.Height) || !validPictureStructure(b, typ) {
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

// PreparedProfile is the private initial profile for a new identity.
type PreparedProfile struct {
	ProfileExport  `json:"-"`
	PictureVersion *uuid.UUID `json:"-"`
}

func (PreparedProfile) String() string { return "[prepared profile]" }

func cleanSeed(seed ProfileSeed) ProfileSeed {
	for _, field := range []**string{&seed.GivenName, &seed.FamilyName, &seed.Name} {
		if *field != nil {
			value, err := ValidateDisplayName(**field)
			if err != nil {
				*field = nil
			} else {
				*field = &value
			}
		}
	}
	if seed.PictureURL != nil && !validDestination(*seed.PictureURL) {
		seed.PictureURL = nil
	}
	return seed
}

// PrepareProfileSeed normalizes optional claims and image bytes before creation.
// The caller must approve the source and fetch the image. No URL is fetched here.
func PrepareProfileSeed(seed ProfileSeed, media string, r io.Reader) PreparedProfile {
	seed = cleanSeed(seed)
	p := PreparedProfile{ProfileExport: ProfileExport{FirstName: seed.GivenName, LastName: seed.FamilyName, DisplayName: seed.Name}}
	if r != nil {
		if data, err := picture(media, r); err == nil {
			if version, err := uuid.NewV7(); err == nil {
				p.JPEG, p.PictureVersion = data, &version
			}
		}
	}
	return p
}
