//go:build !ios_extension && !sidecar_http

// The Team share's rule (DESIGN-MCP.md §51.11; Q-AG-6, D-AG-17; AGENT-18's and AGENT-19's admission): a share reaches
// only its owner's Team, all of its members' agents or those named, until it ends or is revoked; a harness login's
// share names the login's kind and exists only after the vendor-terms notice; and a share carries no price.

package sidecar

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A harness share admits a member of its Team, or the one member it names, until it expires or is revoked, and nobody
// else.
func TestHarnessShareAdmitsWithinItsTeamOnly(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	team, otherTeam, dana, sam, lee := NewId(), NewId(), NewId(), NewId(), NewId()
	share := &HarnessShare{GrantId: NewId(), TeamId: team, OwnerMemberId: dana, OwnerName: "Dana", Kind: HarnessShareKindHarness,
		LoginKind: HarnessShareLoginConsumer, Harness: "claude", Model: "harness/claude/opus", Expires: now.Add(7 * 24 * time.Hour),
		TermsShown: true}
	if err := share.Admits(&team, sam, now); err != nil {
		t.Fatalf("a member of the Team: %v", err)
	}
	for name, test := range map[string]struct {
		teamId *Id
		want   error
	}{
		"a network in no Team": {teamId: nil, want: ErrHarnessShareNoTeam},
		"another Team":         {teamId: &otherTeam, want: ErrHarnessShareOtherTeam},
	} {
		if err := share.Admits(test.teamId, sam, now); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := share.Admits(&team, sam, share.Expires); !errors.Is(err, ErrHarnessShareEnded) {
		t.Errorf("at its expiry: %v", err)
	}
	named := *share
	named.MemberIds = []Id{lee}
	if err := named.Admits(&team, sam, now); !errors.Is(err, ErrHarnessShareNotGranted) {
		t.Errorf("a member it doesn't name: %v", err)
	}
	if err := named.Admits(&team, lee, now); err != nil {
		t.Errorf("the member it names: %v", err)
	}
	revoked := *share
	revoked.Revoked = true
	if err := revoked.Admits(&team, sam, now); !errors.Is(err, ErrHarnessShareEnded) {
		t.Errorf("revoked: %v", err)
	}
	for name, change := range map[string]func(share *HarnessShare){
		"no notice":        func(share *HarnessShare) { share.TermsShown = false },
		"no login kind":    func(share *HarnessShare) { share.LoginKind = "" },
		"an unknown login": func(share *HarnessShare) { share.LoginKind = "shared_password" },
		"no Team":          func(share *HarnessShare) { share.TeamId = Id{} },
		"no expiry":        func(share *HarnessShare) { share.Expires = time.Time{} },
		"an unknown kind":  func(share *HarnessShare) { share.Kind = "resale" },
	} {
		changed := *share
		change(&changed)
		if err := changed.Admits(&team, sam, now); err == nil {
			t.Errorf("%s admits", name)
		}
	}
	server := &HarnessShare{GrantId: NewId(), TeamId: team, OwnerMemberId: dana, Kind: HarnessShareKindModelServer,
		Model: "server:dana-gpu", Expires: now.Add(time.Hour)}
	if err := server.Admits(&team, sam, now); err != nil {
		t.Errorf("a model server's share needs no login kind: %v", err)
	}

	shares := []*HarnessShare{share, &revoked, server}
	if admitted := HarnessSharesAdmitting(shares, &team, sam, now); len(admitted) != 2 {
		t.Errorf("%d admitted", len(admitted))
	}
	if found, err := HarnessShareFor(shares, "harness/claude/opus", &team, sam, now); err != nil || found != share {
		t.Errorf("the model's share: %v", err)
	}
	if _, err := HarnessShareFor(shares, "harness/claude/opus", &otherTeam, sam, now); !errors.Is(err, ErrHarnessShareOtherTeam) {
		t.Errorf("from another Team: %v", err)
	}
	if _, err := HarnessShareFor(shares, "harness/codex/gpt", &team, sam, now); !errors.Is(err, ErrHarnessShareNone) {
		t.Errorf("an ungranted model: %v", err)
	}

	// never priced or resold: no field of a share names a price, a cost or a buyer
	fields := reflect.TypeOf(HarnessShare{})
	for i := 0; i < fields.NumField(); i++ {
		name := strings.ToLower(fields.Field(i).Name)
		for _, word := range []string{"price", "cost", "usd", "sale", "buyer"} {
			if strings.Contains(name, word) {
				t.Errorf("a share's %s names %s", fields.Field(i).Name, word)
			}
		}
	}
}
