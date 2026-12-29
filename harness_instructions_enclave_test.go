//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

// The standing instructions an enclave's agents start with.

import (
	"context"
	"errors"
	"testing"
)

// An agents' enclave has no member store of its own. What its agents start with is its sponsor's config, as the daemon
// that serves them reads it, and nothing where none serves.
func TestHarnessInstructionsOfAnEnclavesSponsor(t *testing.T) {
	const file = `{"version":1,"instructions":"Be brief.","agent_mentors":{"login-fixer":{"model":"big"}}}`
	owner := &Sidecar{settings: DefaultSidecarSettings()}
	role := &enclaveHarnessRole{}
	owner.settings.Harness.container = role
	if _, err := owner.HarnessInstructions(t.Context()); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("an enclave no daemon serves gives instructions: %v", err)
	}
	object, err := parseHarnessConfig([]byte(file), DefaultModelsKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	read := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: []byte(file), object: object}
	role.active = &enclaveHarnessService{ctx: t.Context(), read: func(context.Context) (*MemberHarnessConfigRead, error) { return read, nil }}
	instructions, err := owner.HarnessInstructions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if instructions.Text != "Be brief." || instructions.Deadline == nil || instructions.mentors == nil || instructions.mentors.agents["login-fixer"].Model != "big" {
		t.Fatalf("an agent there starts with %+v and the mentors %+v", instructions, instructions.mentors)
	}
	read = &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}
	if instructions, err = owner.HarnessInstructions(t.Context()); err != nil || instructions.Text != "" || instructions.mentors != nil {
		t.Fatalf("a sponsor with no config gives %+v, %v", instructions, err)
	}
}

// Whether a program's run on an agents' enclave may go on is one check: its models key and its disclosures come from one
// read of the sponsor's config, however often its steps ask. The next check reads again, a read that failed answers no
// other step, and no step goes by the read of a service that no longer serves.
func TestEnclavesCheckReadsItsSponsorsConfigOnce(t *testing.T) {
	owner := &Sidecar{settings: DefaultSidecarSettings()}
	role := &enclaveHarnessRole{}
	owner.settings.Harness.container = role
	reads, away := 0, error(nil)
	serve := func(ctx context.Context) {
		role.active = &enclaveHarnessService{ctx: ctx, read: func(context.Context) (*MemberHarnessConfigRead, error) {
			reads++
			if away != nil {
				return nil, away
			}
			return &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}, nil
		}}
	}
	serving, stop := context.WithCancel(t.Context())
	defer stop()
	serve(serving)
	acks := &computeDisclosureInferAcks{sidecar: owner}
	step := func(ctx context.Context) error {
		if _, err := owner.ModelsKey(ctx); err != nil {
			return err
		}
		_, err := acks.Covering(ctx)
		return err
	}
	requireReads := func(what string, want int) {
		t.Helper()
		if reads != want {
			t.Errorf("%s: the sponsor's config was read %d times, want %d", what, reads, want)
		}
		reads = 0
	}

	for check := range 3 {
		ctx := owner.withModelEnclaveConfigCheck(t.Context())
		for range 4 {
			if err := step(ctx); err != nil {
				t.Fatalf("check %d: %v", check+1, err)
			}
		}
		requireReads("a check of four agents", 1)
	}
	if err := step(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireReads("two reads outside a check", 2)

	ctx := owner.withModelEnclaveConfigCheck(t.Context())
	away = errors.New("the vault is away")
	if err := step(ctx); !errors.Is(err, away) {
		t.Fatalf("a check whose vault is away: %v", err)
	}
	away = nil
	if err := step(ctx); err != nil {
		t.Fatalf("the check's next step: %v", err)
	}
	requireReads("a check whose first read failed", 2)

	stop()
	if err := step(ctx); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("a step after the service stopped: %v", err)
	}
	requireReads("a step after the service stopped", 0)
	serve(t.Context())
	if err := step(ctx); err != nil {
		t.Fatalf("a step under the next service: %v", err)
	}
	requireReads("a step under the next service", 1)
}
