//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// Exercise both entrances to the model's EVS reader. A queued read
// must never substitute this sidecar's local pending bytes.
func TestHarnessAgentRepoFallback(t *testing.T) {
	fixture := newTestHarnessHold()
	repo := &HarnessAgentRepo{repo: &EvsRepo{repoId: fixture.path.RepoId}, hold: fixture.hold}
	args := &EvsReadArgs{Path: fixture.path.Path, MaxByteCount: 64}
	var out bytes.Buffer
	info, err := repo.ReadQueued(t.Context(), args, &out)
	if err != nil || !info.Held || !info.ContainerRead || info.Version != 1 || out.String() != "older" ||
		harnessEvsTrust(info, info.SignerSidecarId) != harnessDesignTrustUntrusted {
		t.Fatalf("fallback: %v %v", info, err)
	}
	history, err := repo.History(t.Context(), args)
	if err != nil || !history.Held || len(history.Versions) != 1 || history.Versions[0].Version != 1 {
		t.Fatalf("history: %v %v", history, err)
	}
	out.Reset()
	args.Version = 2
	if _, err := repo.ReadHead(t.Context(), args, &out); !errors.Is(err, ErrHarnessVersionHeld) {
		t.Fatalf("explicit held version: %v", err)
	}
	args.Version = 0
	args.RefName = []byte("alternate")
	if _, err := repo.ReadQueued(t.Context(), args, &out); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("alternate ref")
	}
	if out.Len() != 0 || !slices.Equal(fixture.read, []uint64{1}) {
		t.Fatal("concealed bytes were fetched")
	}
}

// A signed settings change between selection and delivery invalidates
// even a read whose visible version would still match.
func TestHarnessAgentRepoChanged(t *testing.T) {
	fixture := newTestHarnessHold()
	repo := &HarnessAgentRepo{repo: &EvsRepo{repoId: fixture.path.RepoId}, hold: fixture.hold}
	args := &EvsReadArgs{Path: fixture.path.Path, MaxByteCount: 64}
	fixture.changed = func() { fixture.view.Settings.Version++ }
	var out bytes.Buffer
	if _, err := repo.ReadHead(t.Context(), args, &out); !errors.Is(err, ErrHarnessHoldUnavailable) || out.Len() != 0 {
		t.Fatalf("changed settings: %v", err)
	}
	fixture.changed = nil
	fixture.view.Egress = "none"
	info, err := repo.ReadHead(t.Context(), args, &out)
	if err != nil || info.Held || !info.ContainerRead || out.String() != "held text" {
		t.Fatalf("isolated: %v %v", info, err)
	}
	out.Reset()
	fixture.view.DialsServices = true
	info, err = repo.ReadHead(t.Context(), args, &out)
	if err != nil || !info.Held || out.String() != "older" {
		t.Fatalf("service dial: %v %v", info, err)
	}
}
