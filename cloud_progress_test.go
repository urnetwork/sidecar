//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// Manual dispatch of an app's confirmed steps on the wizard's fake cloud and vault. The tests control exactly
// when each run can touch its record. No cloud, wall-clock sleep or stored credential is needed.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The first call leaves a readable record. A second cannot race it, a new id cannot overwrite it, and only the
// creator resumes it after a restart. The designated VM, its invite and the designation are each made once.
func TestCloudCreateProgressSurvivesRestart(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	stackId := NewId()
	params := testCloudCreateParams()
	params.NewStackId = &stackId
	var work func(context.Context)
	launch := func(run func(context.Context)) bool {
		if work != nil {
			t.Fatal("two creates were scheduled")
		}
		work = run
		return true
	}
	create, err := world.wizard.create(t.Context(), params, launch)
	if err != nil || !create.Running || create.Record.StackId != stackId || work == nil ||
		world.record(t, stackId).Step != CloudStepNone || world.minter.count() != 0 {
		t.Fatalf("before the first step: %+v, %v", create, err)
	}
	resume := &CloudCreateParams{StackId: &stackId}
	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := world.wizard.create(wait, resume, launch); !errors.Is(err, context.Canceled) {
		t.Fatalf("the waiting resume did not leave: %v", err)
	}
	work(t.Context())
	work = nil
	status, err := world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Running || status.Pending != "admission" || status.Record.Step != CloudStepEvidence {
		t.Fatalf("the card: %+v, %v", status, err)
	}
	if _, err := world.wizard.create(t.Context(), params, launch); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a new stack tried to replace the old: %v", err)
	}
	world.rebuild(t, world.adapter)
	world.network.selfId = world.store.laptop
	if _, err := world.wizard.create(t.Context(), resume, launch); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("another device resumed the stack: %v", err)
	}
	world.network.selfId = world.store.phone
	world.network.admitted[world.adapter.vmSidecarId] = true
	create, err = world.wizard.create(t.Context(), resume, launch)
	if err != nil || !create.Running || create.Record.Step != CloudStepEvidence || work == nil {
		t.Fatalf("the restarted device: %+v, %v", create, err)
	}
	work(t.Context())
	work = nil
	status, err = world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Running || status.Pending != "" || status.Record.Step != CloudStepDesignate {
		t.Fatalf("after the person's admission: %+v, %v", status, err)
	}
	done, err := world.wizard.create(t.Context(), resume, launch)
	if err != nil || work != nil || done.Running || world.adapter.count("create") != 1 ||
		world.minter.count() != 1 || !slices.Equal(world.network.designated, []Id{world.adapter.vmSidecarId}) {
		t.Fatalf("a completed stack was restarted: %+v, %v", done, err)
	}
}

// Neither a malformed request nor a refused launch mints an invite. A transport failure never sends raw text
// through a status read.
func TestCloudCreateProgressRefusesBadRequests(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	first, second := NewId(), NewId()
	for _, params := range []*CloudCreateParams{
		{NewStackId: &Id{}},
		{NewStackId: &first, StackId: &second},
	} {
		if _, err := world.wizard.BeginCreate(t.Context(), params); CloudErrorCode(err) != CloudCodeInvalid {
			t.Fatalf("invalid stack ids: %v", err)
		}
	}
	params := testCloudCreateParams()
	params.NewStackId = &first
	if _, err := world.wizard.create(t.Context(), params, func(func(context.Context)) bool { return false }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a closing owner: %v", err)
	}
	status, err := world.wizard.Status(t.Context(), first)
	if err != nil || status.Running || status.Record.Step != CloudStepNone || world.minter.count() != 0 {
		t.Fatalf("a step ran after shutdown: %+v, %v", status, err)
	}
	world.minter.failOnce = errors.New("transport detail with synthetic-canary")
	var run func(context.Context)
	_, err = world.wizard.create(t.Context(), &CloudCreateParams{StackId: &first}, func(next func(context.Context)) bool {
		run = next
		return true
	})
	if err != nil || run == nil {
		t.Fatalf("the stopped create could not resume: %v", err)
	}
	run(t.Context())
	status, err = world.wizard.Status(t.Context(), first)
	if err != nil || status.Running || status.Code != CloudCodeUnavailable || strings.Contains(status.Message, "synthetic-canary") {
		t.Fatalf("the failed step: %+v, %v", status, err)
	}
}

// Empty, valid and malformed inventory keys. Read only the credential namespace in stable id order.
func TestCloudCredentialStackIds(t *testing.T) {
	secrets := newGkmTestSecrets()
	store := NewCloudCredentialStore(secrets)
	if err := secrets.Put("cloud_key/other", []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if ids, err := store.StackIds(); err != nil || len(ids) != 0 {
		t.Fatalf("no credentials: %v, %v", ids, err)
	}
	first := Id{1}
	second := Id{2}
	for _, id := range []Id{second, first} {
		if err := store.Put(&CloudCredential{StackId: id, Cloud: CloudGcp}); err != nil {
			t.Fatal(err)
		}
	}
	if ids, err := store.StackIds(); err != nil || !slices.Equal(ids, []Id{first, second}) {
		t.Fatalf("both credentials: %v, %v", ids, err)
	}
	for _, name := range []string{cloudCredentialRecordPrefix + "other", cloudCredentialRecordName(Id{}), cloudCredentialRecordPrefix + strings.Repeat("A", 32)} {
		if err := secrets.Put(name, []byte("synthetic")); err != nil {
			t.Fatal(err)
		}
		if ids, err := store.StackIds(); !errors.Is(err, ErrCloudCredentialUnreadable) || len(ids) != 0 {
			t.Fatalf("an invalid key returned a stack: %v, %v", ids, err)
		}
		if err := secrets.Delete(name); err != nil {
			t.Fatal(err)
		}
	}
}
