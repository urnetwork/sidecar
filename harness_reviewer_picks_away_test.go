//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
)

// A vault whose reads of the member's config end with err.
type testReviewerPicksVault struct {
	MemberHarnessConfigVault
	err error
}

func (self *testReviewerPicksVault) History(context.Context, *EvsReadArgs) (*EvsHistory, error) {
	return nil, self.err
}

func (self *testReviewerPicksVault) ReadHead(context.Context, *EvsReadArgs, io.Writer) (*EvsFileInfo, error) {
	return nil, self.err
}

// PROG-3. A device that has not read its member's model picks since it started looks for a program's reviewer, and the
// read is overtaken by the vault's other writers or finds the store away. No reviewer was refused, and the error says
// so: a schedule stays due on it (ProgramStanding.checkStart), where the bare refusal ended its timer until the person
// approved it again. It is ErrHarnessReviewUnavailable all the same, for the callers that show it.
func TestReviewerSaysWhyThePersonsPicksWereNotRead(t *testing.T) {
	device, memberId, vaultId := testConfigId("picks device"), testConfigId("picks member"), testConfigId("picks vault")
	authority := &testMemberConfigAuthority{
		members:         map[Id]Id{device: memberId},
		consented:       map[Id]bool{device: true},
		approvalCapable: map[Id]bool{device: true},
		vaults:          map[Id]Id{memberId: vaultId},
	}
	vault := &testReviewerPicksVault{}
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self:      func() (Id, error) { return device, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
		Vault:     func(Id) MemberHarnessConfigVault { return vault },
	})
	if err != nil {
		t.Fatal(err)
	}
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
	choice := &harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}
	for _, c := range []struct {
		label string
		err   error
		says  func(error) bool
	}{
		{label: "overtaken", err: ErrEvsReadStale, says: evsReadOvertaken},
		{label: "away", err: &EvsError{Status: http.StatusServiceUnavailable}, says: harnessStoreAway},
	} {
		vault.err = c.err
		_, err := harness.selectDeliveryReviewer(t.Context(), &HarnessAgentSpec{}, nil, nil, choice, nil, false)
		if !errors.Is(err, ErrHarnessReviewUnavailable) || !c.says(err) {
			t.Errorf("%s: %v, want the reviewer unavailable with the read's own error", c.label, err)
		}
	}
}
