//go:build !ios_extension && !sidecar_http

// This device's note about its plan sign-ins (plan_known.go): one install, and no way to spread work over accounts.
package sidecar

import (
	"errors"
	"regexp"
	"testing"
	"time"
)

func newTestPlanKnown() (*planKnown, *searchMemoryStore) {
	notes := newSearchMemoryStore()
	return &planKnown{notes: func() (SidecarStore, error) { return notes, nil }, settings: DefaultPlanSettings()}, notes
}

// A signed-in account's connection, as a limit is noted for it.
func testPlanKnownLogin(subject string) *Connection {
	return &Connection{Kind: ConnectionKindPlan, Subject: subject, Issuer: &ConnectionIssuer{Iss: "https://issuer.browser.example"}, Plan: &PlanLogin{Id: PlanIdChatGpt},
		Account: &ConnectionAccount{Name: subject + "@example.com"}, Tokens: []*ConnectionTokenEntry{{ClientId: "client-of-" + subject}}}
}

// The host id is a random version 4 UUID, one per device, kept over restarts and made anew only where the note is lost.
func TestPlanHostIdIsAKeptUuid(t *testing.T) {
	known, notes := newTestPlanKnown()
	first, err := known.hostId()
	if err != nil {
		t.Fatal(err)
	}
	if urn := planHostIdUrn(first); !regexp.MustCompile("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").MatchString(urn) {
		t.Fatalf("%s is no version 4 UUID", urn)
	}
	again := &planKnown{notes: known.notes, settings: known.settings}
	if kept, err := again.hostId(); err != nil || kept != first {
		t.Fatalf("after a restart: %s %v", kept, err)
	}
	other, _ := newTestPlanKnown()
	if another, err := other.hostId(); err != nil || another == first {
		t.Fatalf("another device: %s %v", another, err)
	}
	notes.files[planKnownNoteName] = []byte("{")
	if fresh, err := again.hostId(); err != nil || fresh == first || len(fresh) != 32 {
		t.Fatalf("a note that does not read: %s %v", fresh, err)
	}
}

// An account at its limit keeps every other one of its plan out, whatever signs in or out meanwhile, until its time has
// come or it answered again. Another plan is not concerned.
func TestPlanKnownHoldsOneAccount(t *testing.T) {
	known, _ := newTestPlanKnown()
	now := time.UnixMilli(1_790_000_000_000)
	iss := "https://issuer.browser.example"
	limited := testPlanKnownLogin("a")
	if !known.mayHold() {
		t.Fatal("a note not read yet counts as one with a hold")
	}
	if err := known.remember(&planKnownAccount{PlanId: PlanIdChatGpt, Iss: iss, Subject: "a", Name: "a@example.com", ClientId: "client-of-a"}); err != nil {
		t.Fatal(err)
	}
	if err := known.checkAnother(PlanIdChatGpt, iss, "b", now); err != nil || known.mayHold() {
		t.Fatalf("another account with no limit: %v", err)
	}
	if err := known.hold(limited, now.Add(time.Hour).UnixMilli()); err != nil || !known.mayHold() {
		t.Fatal(err)
	}
	// many sign-ins of others do not push the hold out of the note
	for index := range 2 * known.settings.KnownAccountMaxCount {
		if err := known.remember(&planKnownAccount{PlanId: PlanIdGrok, Iss: "https://issuer.device.example", Subject: string(rune('c' + index))}); err != nil {
			t.Fatal(err)
		}
	}
	for _, subject := range []string{"b", ""} {
		if err := known.checkAnother(PlanIdChatGpt, iss, subject, now); !errors.Is(err, ErrPlanAnotherAtLimit) {
			t.Errorf("%q beside an account at its limit: %v", subject, err)
		}
	}
	if err := known.checkAnother(PlanIdChatGpt, "https://other.example", "a", now); !errors.Is(err, ErrPlanAnotherAtLimit) {
		t.Errorf("the same subject of another company: %v", err)
	}
	if err := known.checkAnother(PlanIdChatGpt, iss, "a", now); err != nil {
		t.Errorf("the account itself: %v", err)
	}
	if err := known.checkAnother(PlanIdGrok, "https://issuer.device.example", "z", now); err != nil {
		t.Errorf("another plan: %v", err)
	}
	// signing in again keeps the hold
	if err := known.remember(&planKnownAccount{PlanId: PlanIdChatGpt, Iss: iss, Subject: "a", ClientId: "client-of-a"}); err != nil {
		t.Fatal(err)
	}
	if err := known.checkAnother(PlanIdChatGpt, iss, "b", now); !errors.Is(err, ErrPlanAnotherAtLimit) {
		t.Errorf("after the account signed in again: %v", err)
	}
	if err := known.checkAnother(PlanIdChatGpt, iss, "b", now.Add(time.Hour)); err != nil {
		t.Errorf("once its time has come: %v", err)
	}
	if err := known.hold(limited, 0); err != nil {
		t.Fatal(err)
	}
	if err := known.checkAnother(PlanIdChatGpt, iss, "b", now); err != nil || known.mayHold() {
		t.Errorf("once it answered again: %v", err)
	}
	if err := (&planKnown{settings: known.settings}).checkAnother(PlanIdChatGpt, iss, "b", now); err == nil {
		t.Error("with no note to read, another account passed")
	}
}
