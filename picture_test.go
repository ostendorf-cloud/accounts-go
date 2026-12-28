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
