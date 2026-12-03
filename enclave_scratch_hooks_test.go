//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The scratch volume's keys on the hooks leg (ENC-M14-11): the privacy harness sees each where it is made, and what
// the runner was handed is those keys, so a scan for them finds them nowhere else.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

// Each key reaches testHookSecret once, at its making, under its own kind, and is the key its command took.
func TestEnclaveScratchKeysSeen(t *testing.T) {
	stateLock := sync.Mutex{}
	seen := map[string][][]byte{}
	SetTestHooks(&TestHooks{Secret: func(kind string, secret []byte) {
		stateLock.Lock()
		defer stateLock.Unlock()
		seen[kind] = append(seen[kind], secret)
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	runner := &testEnclaveScratchRunner{}
	if _, err := NewEnclaveScratchVolume(&EnclaveScratchVolumeArgs{Runner: runner}).Format(context.Background()); err != nil {
		t.Fatal(err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	crypt, integrity := seen["enclave_scratch_crypt_key"], seen["enclave_scratch_integrity_key"]
	if len(crypt) != 1 || len(integrity) != 1 || !bytes.Equal(crypt[0], runner.runs[2].stdinKey) ||
		!bytes.Equal(integrity[0], runner.runs[0].descriptorKey) {
		t.Errorf("the keys seen: crypt %d, integrity %d", len(crypt), len(integrity))
	}
}
