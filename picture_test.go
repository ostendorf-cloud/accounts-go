// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"testing"
)

func testPNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	src := image.NewNRGBA(image.Rect(0, 0, 60, 20))
	draw.Draw(src, src.Bounds(), image.Black, image.Point{}, draw.Src)
	draw.Draw(src, image.Rect(20, 0, 40, 20), image.Transparent, image.Point{}, draw.Src)
	draw.Draw(src, image.Rect(25, 5, 35, 15), image.NewUniform(color.RGBA{R: 255, A: 255}), image.Point{}, draw.Src)
	must(t, png.Encode(&b, src))
	return b.Bytes()
}

func pngChunk(b []byte, kind, data string) []byte {
	c := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	c = append(c, kind+data...)
	c = binary.BigEndian.AppendUint32(c, crc32.ChecksumIEEE(c[4:]))
	return bytes.Join([][]byte{b[:33], c, b[33:]}, nil)
}

func TestPicture(t *testing.T) {
	t.Parallel()
	pngData := testPNG(t)
	web, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	must(t, err)
	b, err := picture("image/png", bytes.NewReader(pngChunk(pngData, "tEXt", "Camera\x00SecretLocation")))
	must(t, err)
	if bytes.Contains(b, []byte("SecretLocation")) {
		t.Fatal("text retained")
	}
	img, err := jpeg.Decode(bytes.NewReader(b))
	must(t, err)
	r, g, blue, _ := img.At(128, 128).RGBA()
	wr, wg, wb, _ := img.At(8, 8).RGBA()
	if img.Bounds() != image.Rect(0, 0, 256, 256) || r < 60000 || g > 5000 || blue > 5000 || min(wr, wg, wb) < 60000 {
		t.Fatal("crop or alpha")
	}
	marker := []byte("Exif\x00\x00Camera GPS SecretLocation")
	jpg := bytes.Join([][]byte{b[:2], {255, 225, 0, byte(len(marker) + 2)}, marker, b[2:]}, nil)
	huge := bytes.Clone(pngData)
	binary.BigEndian.PutUint32(huge[16:], 100000)
	binary.BigEndian.PutUint32(huge[29:], crc32.ChecksumIEEE(huge[12:29]))
	_, err = normalizePicture(huge, "image/png", png.DecodeConfig, func(io.Reader) (image.Image, error) {
		t.Fatal("decoded oversized header")
		return nil, ErrInvalid
	})
	expectError(t, err, ErrInvalid)
	animated := bytes.Join([][]byte{web[:12], []byte("VP8X\x0a\x00\x00\x00\x02"), make([]byte, 9), web[12:]}, nil)
	binary.LittleEndian.PutUint32(animated[4:], uint32(len(animated)-8))
	exact := append(bytes.Clone(jpg), make([]byte, maxUpload-len(jpg))...)
	for _, tc := range []struct {
		name, typ string
		data      []byte
		want      error
	}{
		{"jpeg", "image/jpeg", jpg, nil},
		{"webp", "image/webp", web, nil},
		{"exact", "image/jpeg", exact, nil},
		{"over", "image/jpeg", append(exact, 1), ErrPictureLarge},
		{"huge", "image/png", huge, ErrInvalid},
		{"truncated", "image/png", pngData[:35], ErrInvalid},
		{"mismatch", "image/jpeg", pngData, ErrInvalid},
		{"svg", "image/png", []byte("<svg/>"), ErrInvalid},
		{"text", "image/jpeg", []byte("hello"), ErrInvalid},
		{"unsupported", "image/gif", nil, ErrPictureMedia},
		{"animated", "image/png", pngChunk(pngData, "acTL", string(make([]byte, 8))), ErrInvalid},
		{"animated webp", "image/webp", animated, ErrInvalid},
		{"short webp", "image/webp", web[:20], ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := picture(tc.typ, bytes.NewReader(tc.data))
			expectError(t, err, tc.want)
			if err == nil {
				if len(out) > 262144 || bytes.Contains(out, marker) || bytes.Contains(out, []byte("Camera")) {
					t.Fatal("metadata or size")
				}
				_, err = jpeg.Decode(bytes.NewReader(out))
				must(t, err)
			}
		})
	}
	overflow := bytes.NewReader(make([]byte, maxUpload+100))
	_, err = picture("image/png", io.MultiReader(overflow))
	expectError(t, err, ErrPictureLarge)
	if overflow.Len() != 99 {
		t.Fatal("unbounded read")
	}
	for _, size := range [][3]int{{8192, 1, 1}, {1, 8192, 1}, {4000, 4000, 1}, {4000, 4001, 0}, {8193, 1, 0}, {0, 1, 0}, {1, 8193, 0}} {
		if validSize(size[0], size[1]) != (size[2] == 1) {
			t.Error(size)
		}
	}
}

// Split the AC coefficients of one gray block across separate scans.
func progressiveJPEG(t *testing.T, scans int) []byte {
	t.Helper()
	var buf bytes.Buffer
	must(t, jpeg.Encode(&buf, image.NewGray(image.Rect(0, 0, 8, 8)), nil))
	b := buf.Bytes()
	frame := bytes.Index(b, []byte{0xff, 0xc0})
	start := bytes.Index(b, []byte{0xff, 0xda})
	if frame < 0 || start <= frame {
		t.Fatal("missing JPEG frame or scan")
	}
	b[frame+1] = 0xc2
	// A zero DC difference (00) and empty AC bands (1010), padded with ones.
	b = append(b[:start], 0xff, 0xda, 0, 8, 1, 1, 0, 0, 0, 0, 0x3f)
	for i := 1; i < scans; i++ {
		end := i
		if i == scans-1 {
			end = 63
		}
		b = append(b, 0xff, 0xda, 0, 8, 1, 1, 0, byte(i), byte(end), 0, 0xaf)
	}
	return append(b, 0xff, 0xd9)
}

func TestPictureJPEGScans(t *testing.T) {
	t.Parallel()
	atLimit := progressiveJPEG(t, 32)
	// Ignore marker bytes in metadata and after the end of the image.
	withMetadata := bytes.Join([][]byte{atLimit[:2], {0xff, 0xe1, 0, 4, 0xff, 0xda}, atLimit[2:], {0xff, 0xda}}, nil)
	_, err := picture("image/jpeg", bytes.NewReader(withMetadata))
	must(t, err)

	over := progressiveJPEG(t, 33)
	_, err = jpeg.Decode(bytes.NewReader(over))
	must(t, err)
	_, err = normalizePicture(over, "image/jpeg", jpeg.DecodeConfig, func(io.Reader) (image.Image, error) {
		t.Fatal("decoded JPEG above the scan limit")
		return nil, ErrInvalid
	})
	expectError(t, err, ErrInvalid)
}

func TestPictureJPEGMarkers(t *testing.T) {
	t.Parallel()
	b := progressiveJPEG(t, 32)
	prefix := b[:len(b)-2]
	for _, tc := range []struct {
		name string
		tail []byte
		want bool
	}{
		{"stuffing and restart", []byte{0xff, 0, 0xda, 0xff, 0xd0, 0xff, 0xff, 0xd9}, true},
		{"missing end", nil, false},
		{"truncated marker", []byte{0xff}, false},
		{"truncated length", []byte{0xff, 0xe1, 0}, false},
		{"short segment", []byte{0xff, 0xe1, 0, 1, 0xff, 0xd9}, false},
		{"truncated segment", []byte{0xff, 0xe1, 0, 8, 0xff, 0xd9}, false},
		{"extra scan after restart", []byte{0xff, 0xd7, 0xff, 0xff, 0xda, 0, 2, 0xff, 0xd9}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := boundedJPEG(append(bytes.Clone(prefix), tc.tail...)); got != tc.want {
				t.Fatalf("boundedJPEG = %v, want %v", got, tc.want)
			}
		})
	}
}
