//go:build sidecar_testhooks

package fault

import "testing"

// FS-149 at T2: the listeners list's network-own, live, blinded-by-token-path entries, each checked against its
// listener's binding, beside its twin, a holder's entry whose claim does not cover its store_genesis, refused.
func TestFs149ListenersList(t *testing.T) {
	RunRow(t, "FS-149", "", nil)
}
