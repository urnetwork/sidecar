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
