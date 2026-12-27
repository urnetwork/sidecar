//go:build sidecar_testhooks

// What the tests of the secrets' hook share: under the tag every key a derivation, a draw or an unwrap makes reaches
// the privacy harness's hook by value and under its name, and a test keeps what was hooked and looks for it.

package sidecar

import (
	"bytes"
	"slices"
	"testing"
)

// Keeps everything hooked until the test ends.
type secretHookRecorder struct {
	kindSecrets map[string][][]byte
}

// Installs a recorder for this test.
func recordSecretHooks(t *testing.T) *secretHookRecorder {
	t.Helper()
	recorder := &secretHookRecorder{kindSecrets: map[string][][]byte{}}
	t.Cleanup(func() { SetTestHooks(nil) })
	SetTestHooks(&TestHooks{
		Secret: func(kind string, secret []byte) {
			recorder.kindSecrets[kind] = append(recorder.kindSecrets[kind], secret)
		},
	})
	return recorder
}

// Fails the test unless this value was hooked under this kind.
func (self *secretHookRecorder) require(t *testing.T, kind string, secret []byte) {
	t.Helper()
	if len(secret) == 0 {
		t.Errorf("%s: nothing to look for", kind)
	}
	if !slices.ContainsFunc(self.kindSecrets[kind], func(hooked []byte) bool { return bytes.Equal(hooked, secret) }) {
		t.Errorf("%s did not reach the hook", kind)
	}
}
