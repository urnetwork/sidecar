//go:build !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// Any bytes at all as a segment: read whole, refused, or taken for a tail, and never more than what was appended.
func FuzzNetworkLogSegment(f *testing.F) {
	disk, keyStore := newTestDisk(), newFakeKeyStore()
	instance, err := newSidecarInstance(f.Context(), &SidecarInstanceArgs{Backend: disk, KeyStore: keyStore,
		Settings: cheapKeychainSettings()}, newTestClock().now, newTestClock().after, bytes.NewReader(make([]byte, 1024*1024)))
	if err != nil {
		f.Fatal(err)
	}
	if err := instance.Unlock(nil); err != nil {
		f.Fatal(err)
	}
	opened, err := instance.createKeychain(testNetworkId)
	if err != nil {
		f.Fatal(err)
	}
	for range 3 {
		// the log's own from here: it clears the content once the file is written
		ops := []networkLogOp{{class: "one", path: "one/a", content: []byte("a1")}, {path: "one/b", isRemove: true}}
		batch, err := opened.log.append(ops, instance.storeEpoch.Load())
		if err != nil {
			f.Fatal(err)
		}
		if err := opened.log.wait(batch); err != nil {
			f.Fatal(err)
		}
	}
	segment := disk.files[networkFilePath(testNetworkId, networkLogPath(1))].content
	f.Add(segment)
	f.Add(segment[:len(segment)/2])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, encoded []byte) {
		content, err := opened.log.readSegment(1, encoded)
		if err != nil {
			if !errors.Is(err, ErrSidecarStoreFailed) {
				t.Fatal(err)
			}
			return
		}
		if 3 < len(content.opGroups) || int64(len(encoded)) < content.byteCount {
			t.Fatalf("%d batches in %d of %d bytes", len(content.opGroups), content.byteCount, len(encoded))
		}
		for _, group := range content.opGroups {
			if len(group) != 2 || string(group[0].content) != "a1" || !group[1].isRemove {
				t.Fatalf("a batch nobody appended: %v", group)
			}
		}
		decoded, err := decodeNetworkLogOps(encoded)
		if err == nil {
			if again, err := encodeNetworkLogOps(decoded); err != nil || !bytes.Equal(again, encoded) {
				t.Fatalf("a batch reads back as another: %v", err)
			}
		}
	})
}
