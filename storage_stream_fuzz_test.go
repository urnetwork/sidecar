//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The StoreOpen header's fuzz target: whatever a dialer sends first, the header reads as kind 1 or 2 of version 1, or
// as ErrStoreOpenInvalid or a short read, and never panics; a kind it reads writes back as the same two bytes.

package sidecar_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func FuzzStorageStreamStoreOpen(f *testing.F) {
	for _, seed := range [][]byte{{1, 1}, {1, 2}, {1, 0}, {0, 1}, {1}, {}, {1, 2, 0, 0, 0, 5}, {255, 255}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		kind, err := sidecar.ReadStoreOpen(bytes.NewReader(data))
		switch {
		case len(data) < 2:
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%x: %v", data, err)
			}
		case data[0] == sidecar.StoreOpenVersion && (data[1] == 1 || data[1] == 2):
			header := sidecar.StoreOpenHeader(kind)
			if err != nil || !bytes.Equal(header[:], data[:2]) {
				t.Fatalf("%x read as %v, %v", data, kind, err)
			}
			if kind != protocol.StoreOpenKind_STORE_OPEN_HTTP && kind != protocol.StoreOpenKind_STORE_OPEN_HINTS {
				t.Fatalf("%x read as %v", data, kind)
			}
		default:
			if !errors.Is(err, sidecar.ErrStoreOpenInvalid) {
				t.Fatalf("%x: %v", data, err)
			}
		}
	})
}
