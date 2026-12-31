//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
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

// PAR-13. A run that the person works on goes on while the store is silent (DESIGN-COMPUTE 7.10, owner decision 1142), its
// reviewer among it: a model on the device is picked by what the device last read of the person's picks, and a remote
// one never. The check of a program's schedule keeps the store's silence as its error, so the schedule stays due.
func TestAPersonsRunFindsItsReviewerWhileTheStoreIsSilent(t *testing.T) {
	ctx := t.Context()
	router := newTestInferRouterWorld(t, nil)
	core := newTestSafetyApprovalWorld(t, `{"version":1}`, newSidecarComputeRegistration(computeInferComponentName,
		func(*Sidecar) (*sidecarInfer, error) { return &sidecarInfer{router: router.router}, nil }, nil)).core
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: core}, router: router.router}
	choice := &harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}
	pick := func(run *HarnessRun) (*harnessReviewPick, error) {
		return harness.selectDeliveryReviewer(ctx, &HarnessAgentSpec{}, []string{"local-gemma-4-e4b-off"}, run, choice, nil, run != nil)
	}
	check := func(when string) {
		t.Helper()
		if picked, err := pick(&HarnessRun{}); err != nil || picked.selection.Entry.Kind != InferCatalogKindLocal {
			t.Errorf("%s, the person's run picks %+v as its reviewer: %v", when, picked, err)
		}
	}
	check("with the store there")
	if _, err := pick(nil); err != nil {
		t.Errorf("with the store there, a program's check finds no reviewer: %v", err)
	}
	core.MemberReplica().evs.http.transport = wrapSidecarApiTransport(evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	}))
	check("with a silent store")
	if picked, err := pick(nil); !errors.Is(err, ErrHarnessReviewUnavailable) || !storeDidNotAnswer(err) {
		t.Errorf("with a silent store, a program's check picks %+v: %v, want the store's silence", picked, err)
	}
}

// Only a run whose work stays on the device goes by the reviewer settings that the device last read (DESIGN-COMPUTE 7.10,
// owner decision 1142). The person turns a reviewer on, or a remote one off, on their phone, and the laptop's next prompt
// starts in the moments in which it takes the store for silent: the work of a remote model, and what a remote reviewer is
// sent, goes by the settings as they are now, or not at all.
func TestARunThatLeavesTheDeviceReadsItsReviewerNow(t *testing.T) {
	const local, remote = "local-gemma-4-e4b-off", "engy-glm-5.2-high"
	ctx := t.Context()
	world := newTestSafetyApprovalWorld(t, `{"version":1,"agent_reviewers":{"sam":{"reviewer":{"model":"auto","on":false}},`+
		`"kim":{"reviewer":{"model":"`+remote+`","on":true}}}}`)
	client := world.core.MemberReplica().evs.http
	harness := &Harness{router: newTestInferRouterWorld(t, nil).router, reviewSettings: world.core.deliveryReviewSettings}
	expect := func(when, name, model, want, refusal string) {
		t.Helper()
		choice, err := (&harnessAgent{harness: harness, model: model, spec: &HarnessAgentSpec{Name: name}}).reviewChoice(ctx)
		got := "none"
		if choice != nil {
			got = choice.Reviewer.Model
		}
		if refusal != "" && (choice != nil || !errors.Is(err, ErrHarnessReviewUnavailable) || !strings.Contains(err.Error(), refusal)) ||
			refusal == "" && (err != nil || got != want) {
			t.Errorf("%s, %s's run on %s has the reviewer %s: %v", when, name, model, got, err)
		}
	}
	expect("with the store there", "sam", local, "none", "")
	expect("with the store there", "sam", remote, "none", "")
	expect("with the store there", "kim", local, remote, "")

	answering := client.transport
	client.transport = wrapSidecarApiTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	}))
	expect("with a silent store", "sam", local, "none", "")
	expect("with a silent store", "sam", remote, "", inferNeedsConnectionMessage)
	expect("with a silent store", "kim", local, "", inferNeedsConnectionMessage)

	// the store answers again, and the device still goes by its silence
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"agent_reviewers":{` +
		`"sam":{"reviewer":{"model":"auto","on":true}},"kim":{"reviewer":{"model":"auto","on":false}}}}`)})
	client.transport = answering
	expect("once the store answers", "sam", local, "none", "")
	expect("once the store answers", "sam", remote, "auto", "")
	expect("once the store answers", "kim", local, "none", "")
}
