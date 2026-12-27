//go:build js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// The approvals setting in a real browser build, over the person's own device and vault: auto is refused through the
// setting's own call, through a review, and through any other write of their config, each before anything is signed or
// sent. Ask is written, so what refuses is the rule and not the build.
func TestSafetyApprovalsAreNeverTurnedOnInABrowser(t *testing.T) {
	ctx := t.Context()
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	world := newTestMemberConfigCore(t, `{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`, RealClock{})
	server := world.writer(t)
	if err := world.core.SetSafetyApprovalSettings(ctx, confirmed, `{"mode":"auto"}`); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("the setting: %v", err)
	}

	// as a review of auto would stand: opening one needs a policy, which no page has a store for
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	place, _, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	source := world.core.replicaSafetyApprovalSource()
	scope, err := source.take()
	if err != nil {
		t.Fatal(err)
	}
	config, err := store.readAt(ctx, place)
	if err != nil {
		t.Fatal(err)
	}
	review := &SafetyApprovalSettingsReview{owner: world.core, source: source, scope: scope, store: store, place: place, target: safetyApprovalModeAuto}
	if err := review.recordConfig(config); err != nil {
		t.Fatal(err)
	}
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, review, nil); committed || !errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("a review: %t, %v", committed, err)
	}

	for _, edit := range []*MemberHarnessConfigEdit{
		{Path: []string{harnessApprovalsKey}, Value: []byte(`{"mode":"auto"}`)},
		{Path: []string{harnessApprovalsKey}},
	} {
		_, err := store.Update(ctx, confirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
			return []*MemberHarnessConfigEdit{edit}, nil
		})
		if !errors.Is(err, ErrHarnessConfigRefused) {
			t.Errorf("the key as %q: %v", edit.Value, err)
		}
	}
	if len(server.uploads) != 0 || len(server.postedStatements) != 0 {
		t.Fatalf("%d uploads and %d pushes", len(server.uploads), len(server.postedStatements))
	}

	world = newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	server = world.writer(t)
	if err := world.core.SetSafetyApprovalSettings(ctx, confirmed, `{"mode":"ask"}`); err != nil {
		t.Fatal(err)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("asking filed %d pushes", len(server.postedStatements))
	}
}
