//go:build !js && !ios_extension && !sidecar_http

// The frozen file a share writes on this Sidecar (program_share.go's writeFrozen) against the signed synthetic member
// scope and private native store of program_export_test.go.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// A share renders its frozen file twice, at review for the card's SHA-256 and at the effect for the vault, so a review
// renders the same bytes each time, the bytes export writes for it, and renders nothing past its expiry; neither render
// spends the review.
func TestShareFrozenFileRendersTheSameBytes(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	render := func() ([]byte, error) {
		t.Helper()
		release := fixture.host.instance.Hold()
		defer release()
		keychain := fixture.scope.keychain
		generation, err := keychain.holdGeneration(0)
		if err != nil {
			t.Fatal(err)
		}
		defer keychain.releaseGeneration(generation)
		stage := testNewAgentxStage(t, fixture.host.LocalStore(), 0)
		var output bytes.Buffer
		err = review.writeFrozen(t.Context(), fixture.scope, stage, &output)
		return output.Bytes(), err
	}
	first, err := render()
	if err != nil || len(first) == 0 {
		t.Fatalf("the first render: %d bytes, %v", len(first), err)
	}
	second, err := render()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("the second render differs: %v", err)
	}
	if review.used.Load() {
		t.Fatal("a render spent the review")
	}
	exported, err := fixture.write(t, review)
	if err != nil || !bytes.Equal(exported, first) {
		t.Fatalf("export wrote other bytes: %v", err)
	}
	other, _ := fixture.review(t, testProgramDefinition())
	fixture.clock.Advance(fixture.host.settings.Program.ReviewTtl)
	review = other
	if data, err := render(); len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatalf("a render at the review's expiry: %d bytes, %v", len(data), err)
	}
}

// A person's approved share meets the device's own keychain write, as its first push to a new repository makes one, and
// waits it out: the write says nothing of the person or the program, and a refusal here would spend the approval on "the
// effect did not happen". A write that outlasts ReviewCheckTimeout is refused.
func TestShareFrozenFileWaitsForAKeychainWrite(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	fixture.clock.firesWaits = true
	review, _ := fixture.review(t, testProgramDefinition())
	gate := fixture.scope.keychain.persistLock
	// one check begun with the write held, once it has set its bound
	check := func() <-chan bool {
		t.Helper()
		gate.Lock()
		waits, _ := fixture.clock.waitCount.Get()
		checked := make(chan bool, 1)
		go func() { checked <- review.current(t.Context()) }()
		fixture.clock.awaitWaitCount(waits + 1)
		return checked
	}

	checked := check()
	gate.Unlock()
	if !<-checked {
		t.Fatal("a keychain write that ended refused the share")
	}

	checked = check()
	fixture.clock.Advance(fixture.host.settings.Program.ReviewCheckTimeout)
	if <-checked {
		t.Fatal("the share went on while the keychain write was held")
	}
	gate.Unlock()
}

// Any statement of the network moves the configuration's head while a person decides, so an approved share is held to
// their enrollment under the newest head, not to the head it was reviewed under.
func TestShareFrozenFileStandsUnderALaterHead(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	fixture.net.consentedMember("new member while the person decides")
	if fixture.scope.Current() || !review.current(t.Context()) {
		t.Fatal("a later head refused the share")
	}
	if data, err := fixture.write(t, review); err != nil || len(data) == 0 {
		t.Fatalf("the file under a later head: %d bytes, %v", len(data), err)
	}
	review, _ = fixture.review(t, testProgramDefinition())
	fixture.scope.generation.cancel()
	if review.current(t.Context()) {
		t.Fatal("the review stands past its enrollment's end")
	}
}

// The read behind a review captures the person's scope across the device's own keychain write.
func TestProgramExportCapturesPastAKeychainWrite(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	gate := fixture.scope.keychain.persistLock
	gate.Lock()
	captured := make(chan error, 1)
	go func() {
		_, err := fixture.host.captureSettledMemberTeamScope(t.Context(), fixture.scope.state.Sidecar(fixture.scope.owner.identity.SidecarId).MemberId)
		captured <- err
	}()
	gate.Unlock()
	if err := <-captured; err != nil {
		t.Fatalf("a keychain write that ended refused the capture: %v", err)
	}
}
