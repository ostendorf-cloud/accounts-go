// SPDX-License-Identifier: Apache-2.0

package sealed

import "testing"

func TestSeal(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	data := []byte("binding")
	box, err := Seal(key, []byte("value"), data)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Open(key, box, data)
	if err != nil || string(plain) != "value" || len(box) != 33 {
		t.Fatal("round trip", err)
	}
	for _, test := range []struct {
		name           string
		key, box, data []byte
	}{
		{"short", key, box[:1], data}, {"binding", key, box, nil}, {"invalid key", key[:16], box, data}, {"different key", append([]byte{1}, key[1:]...), box, data},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Open(test.key, test.box, test.data); err == nil {
				t.Fatal("opened")
			}
		})
	}
}
