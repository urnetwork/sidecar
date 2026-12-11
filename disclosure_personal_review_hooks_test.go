//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestPersonalDisclosureReviewFencesFirstSeenAndOpenedMarksAtCommit(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	path := networkFilePath(world.net.networkId, computeDisclosureMarksDirectory+"/"+computeDisclosureMarksName)
	backend := world.core.instance.backend
	hold := func() *bool {
		reached := false
		SetTestHooks(&TestHooks{Barrier: func(name, key string) {
			if name == "state.commit.before" && key == world.net.networkId.String() {
				reached = true
				world.epoch += 2
			}
		}})
		return &reached
	}
	defer SetTestHooks(nil)

	reached := hold()
	review, list, err := world.core.OpenPersonalComputeDisclosureReview(ctx, world.args("en"))
	if !*reached || review != nil || list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("an old sign-in seeded marks or returned its list: %v", err)
	}
	if reader, err := backend.Open(path); err == nil {
		reader.Close()
		t.Fatal("the superseded first read committed its marks")
	}

	SetTestHooks(nil)
	review, shown := world.open(t, "en")
	readFile := func() []byte {
		reader, err := backend.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	original := readFile()
	reached = hold()
	if err := review.OpenShown(ctx, shown, SidecarActConfirmed); !*reached || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("an old sign-in opened a disclosure: %v", err)
	}
	if !bytes.Equal(original, readFile()) {
		t.Fatal("the superseded Open replaced the committed marks")
	}

	SetTestHooks(nil)
	review, shown = world.open(t, "en")
	follow := &review.scope.client.followLock
	reached = new(bool)
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name == "state.commit.before" && key == world.net.networkId.String() {
			follow.Lock()
			*reached = true
		}
	}})
	err = review.OpenShown(ctx, shown, SidecarActConfirmed)
	if *reached {
		follow.Unlock()
	}
	if !*reached || !errors.Is(err, ErrMemberTeamScopeRefused) || !bytes.Equal(original, readFile()) {
		t.Fatalf("a configuration follow underway admitted the staged Open: %v", err)
	}
}
