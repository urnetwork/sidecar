//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

// The actual sealed log still encodes and validates every row. After the phone's
// decision, the first append to this one approval is its reserve. Interrupt the
// next open or its sealed write. No other path is affected.
type standingOutcomeBackend struct {
	SidecarStoreBackend
	mu      sync.Mutex
	path    string
	opens   int
	failure error
	disk    *standingDiskOutcome
}

func (b *standingOutcomeBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if path == b.path && b.failure != nil {
		b.opens++
		if b.opens == 2 {
			if b.disk != nil {
				return b.disk.interrupt(b.SidecarStoreBackend, path, b.failure)
			}
			return nil, false, b.failure
		}
	}
	return b.SidecarStoreBackend.OpenAppend(path)
}

// StandingRestartForTest keeps the synthetic requester's storage across a
// complete instance reopen. No ledger, gate or record object is handed over.
type StandingRestartForTest struct {
	backend *standingOutcomeBackend
	keys    SidecarKeyStore
	network Id
}

func NewStandingRestartForTest(network Id) *StandingRestartForTest {
	return &StandingRestartForTest{
		backend: &standingOutcomeBackend{SidecarStoreBackend: NewSidecarMemoryBackend()},
		keys:    newFakeKeyStore(), network: network,
	}
}

func (r *StandingRestartForTest) Enroll(t *testing.T, writer Id, seed []byte, clock Clock, authority SidecarAuthority) *Sidecar {
	t.Helper()
	host := enrolledStandingHostOn(t, r.network, writer, seed, clock, newInstanceOn(t, r.backend, r.keys))
	return attachStandingAuthority(t, host, authority)
}

func (r *StandingRestartForTest) InterruptOutcome(approvalId Id) error {
	b := r.backend
	b.mu.Lock()
	defer b.mu.Unlock()
	b.path = networkFilePath(r.network, approvalLedgerDirectoryName+"/"+approvalLedgerName(approvalId))
	b.failure = fmt.Errorf("%w: interrupted approval outcome append", ErrSidecarStoreFailed)
	return b.failure
}

func (r *StandingRestartForTest) Reopen(t *testing.T, previous *Sidecar, clock Clock, authority SidecarAuthority) *Sidecar {
	t.Helper()
	b := r.backend
	b.mu.Lock()
	opens := b.opens
	b.mu.Unlock()
	if opens != 2 {
		t.Fatalf("expected one reservation and a failed outcome append, got %d opens", opens)
	}
	before := previous.Identity()
	previous.closeComputeComponents()
	previous.instance.Close()
	if previous.effectLookup(SidecarActionProgramSchedule) != nil {
		t.Fatal("the old schedule lookup survived closure")
	}

	// Open a new keychain over the same bytes and the same device keystore.
	// No enrollment, replacement signer or new authority is supplied here.
	backend := b.SidecarStoreBackend
	if b.disk != nil {
		backend = b.disk.reopen(t, b.path)
	}
	instance := newInstanceOn(t, backend, r.keys)
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	state, err := loadSidecarIdentity(instance.secrets(r.network, sidecarCoreSecretsNamespace))
	if err != nil {
		t.Fatal(err)
	}
	defer state.keys.erase()
	after := state.identity
	if after.NetworkId != before.NetworkId || after.SidecarId != before.SidecarId ||
		after.ClientId != before.ClientId || after.Generation != before.Generation ||
		!bytes.Equal(after.IdentityPublicKey, before.IdentityPublicKey) || !bytes.Equal(after.ClientPublicKey, before.ClientPublicKey) {
		t.Fatal("reopened a different writer or client generation")
	}
	host := standingHostFromIdentity(t, instance, after, clock)
	return attachStandingAuthority(t, host, authority)
}
