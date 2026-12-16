//go:build sidecar_testhooks

// AN-8's hook sites: a passkey's private key reaches the privacy harness at its making, at each read that opens its
// entry and at each signature, and the creation's write and the assertion's signature sit at barriers a fault
// schedule holds.

package sidecar

import (
	"bytes"
	"context"
	"testing"
)

// The private key reaches testHookSecret as vault_passkey_key when it is made, when another device's read opens the
// entry and when that device signs; the creation's write and the signature pass their barriers.
func TestMailPasskeyKeyReachesTheSecretHook(t *testing.T) {
	recorder := recordHooks(t)
	ctx := context.Background()
	store := newMailVaultTestStore()
	phone := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, phone)
	if _, err := phone.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); err != nil {
		t.Fatal(err)
	}
	key := testMailPasskeyStoredKey(t, store, entryId)
	hookedCount := func() int {
		recorder.stateLock.Lock()
		defer recorder.stateLock.Unlock()
		count := 0
		for _, hooked := range recorder.secrets {
			if bytes.Equal(hooked, key) {
				count += 1
			}
		}
		return count
	}
	made := hookedCount()
	if made < 1 {
		t.Fatal("the key never reached the hook as it was made")
	}
	desktop := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	if _, err := desktop.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId)); err != nil {
		t.Fatal(err)
	}
	// the read that opened the entry and the signature
	if signed := hookedCount() - made; signed < 2 {
		t.Errorf("the key reached the hook %d times at the other device's assertion, not at its read and its use", signed)
	}
	recorder.stateLock.Lock()
	defer recorder.stateLock.Unlock()
	if !recorder.kinds["vault_passkey_key"] {
		t.Fatalf("kinds %v", recorder.kinds)
	}
	for _, barrier := range []string{"mail.passkey.create.write", "mail.passkey.assert.sign", "mail.vault.write.before", "mail.vault.write.after"} {
		if !recorder.barriers[barrier] {
			t.Errorf("barrier %s never fired", barrier)
		}
	}
}
