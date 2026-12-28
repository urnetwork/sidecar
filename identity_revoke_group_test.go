//go:build !ios_extension

// The runs of a landed revocation's effects (identity_revoke_group.go): one for all who ask at its position or an older
// one, and another after one that failed.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A run that failed is never the next removal's answer, at the same position or an older one: the keys are tried again,
// for everything the failed run was for. A run that went well serves them all, and a later position has its own.
func TestGroupRevokeEffectsTryAFailedRunAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	unreachable := errors.New("the key service does not answer")
	answers := []error{unreachable, unreachable, nil, nil}
	ran := []uint64{}
	effects := &groupRevokeEffects{
		sidecar: &Sidecar{log: NewNoopLogger(), clock: RealClock{}}, ctx: ctx, cancel: cancel,
		// one run at a time: each is waited for before the next is asked for
		rotate: func(position uint64) error {
			ran = append(ran, position)
			return answers[len(ran)-1]
		},
	}
	defer effects.close()

	for _, step := range []struct {
		name     string
		position uint64
		err      error
		ran      []uint64
	}{
		{name: "the first removal", position: 7, err: unreachable, ran: []uint64{7}},
		{name: "another device of the same removal", position: 7, err: unreachable, ran: []uint64{7, 7}},
		{name: "an older removal", position: 5, err: nil, ran: []uint64{7, 7, 7}},
		{name: "the same removal, once it went well", position: 7, err: nil, ran: []uint64{7, 7, 7}},
		{name: "a later removal", position: 9, err: nil, ran: []uint64{7, 7, 7, 9}},
	} {
		if err := effects.CommitRevocation(ctx, NewId(), &bridge.AuthPin{Version: step.position}); !errors.Is(err, step.err) {
			t.Fatalf("%s: %v, want %v", step.name, err, step.err)
		}
		if !slices.Equal(ran, step.ran) {
			t.Fatalf("%s: the keys were made for %v, want %v", step.name, ran, step.ran)
		}
	}
}
