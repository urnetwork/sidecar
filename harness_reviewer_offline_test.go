//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

// K-28. The work of a program's agent is reviewed, so each of its prompts picks a reviewer before its model is asked. With the store
// silent the prompt goes on with the reviewer that it had, by the settings this device last read, and waits for the store once. A store
// that answers that it is down stops it, and a choice without an open run needs the vault's answer.
func TestAPromptPicksItsReviewerWhileTheStoreIsSilent(t *testing.T) {
	world := newTestHeldWorld(t)
	world.vault.put(world.laptop, []byte(testMemberOwnSettings))
	store := world.process(t, world.laptop)
	router := newTestInferRouterWorld(t, nil)
	core := &Sidecar{log: NewNoopLogger(), settings: DefaultSidecarSettings()}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			return &sidecarInfer{router: router.router}, nil
		}, nil),
		newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
			return &sidecarModels{sidecar: core, settings: core.settings.ModelsKey, infer: core.settings.Infer, store: store}, nil
		}, nil),
	}))
	t.Cleanup(core.closeComputeComponents)
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: core}, router: router.router}
	run := &HarnessRun{runId: NewId(), agentId: NewId()}
	pick := func(run *HarnessRun) (string, error) {
		choice := &harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}
		picked, err := harness.selectDeliveryReviewer(t.Context(), &HarnessAgentSpec{}, []string{"local-gemma-4-e4b-off"}, run, choice, nil, false)
		if err != nil {
			return "", err
		}
		return picked.selection.Name, nil
	}

	first, err := pick(run)
	if err != nil {
		t.Fatalf("with the store there: %v", err)
	}
	world.vault.err = fmt.Errorf("evs read: %w", storeTransportFailure{error: io.EOF})
	asked := world.vault.count
	for range 3 {
		if again, err := pick(run); err != nil || again != first {
			t.Fatalf("with the store silent, a prompt's reviewer is %q, not %q: %v", again, first, err)
		}
	}
	if count := world.vault.count - asked; count != 1 {
		t.Errorf("three prompts asked the silent store %d times, want once", count)
	}
	if model, err := pick(nil); !errors.Is(err, ErrHarnessReviewUnavailable) || !storeDidNotAnswer(err) {
		t.Errorf("without a run, the silent store gives %q: %v", model, err)
	}

	world.clock.Advance(world.settings.ConfigSilenceTimeout)
	world.vault.err = &EvsError{Status: http.StatusServiceUnavailable}
	if model, err := pick(run); !errors.Is(err, ErrHarnessReviewUnavailable) || !harnessStoreAway(err) {
		t.Errorf("from a store that says it is down, a prompt takes %q: %v", model, err)
	}
}
