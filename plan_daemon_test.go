//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The desktop plan controls are deliberately confined to control mode.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Every mutating method must itself refuse an unconfirmed call, even when
// invoked directly rather than through the daemon's mode dispatch.
func TestPlanMethodsNotForMcpOrSocket(t *testing.T) {
	methods := DaemonPlanMethods()
	if len(methods) != 8 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if !method.Network || method.Confirm != (method.Name != DaemonMethodPlanList) {
			t.Fatalf("%s network=%v confirm=%v", method.Name, method.Network, method.Confirm)
		}
		if method.Confirm {
			_, err := method.Handler(t.Context(), &DaemonCall{Sidecar: &Sidecar{}, Params: json.RawMessage(`{"id":"grok"}`)})
			if !errors.Is(err, ErrPlanSigninRefused) {
				t.Fatalf("%s unconfirmed: %v", method.Name, err)
			}
		}
	}
}

// Only the local grant decides which harness may make a call, and a view names no account id, tenant or token.
func TestPlanListNeverOpensAnAccount(t *testing.T) {
	login := &PlanLogin{Id: PlanIdGrok, Egress: ModelEgressDevice, LimitedUntilMs: 1234, LimitUnknown: true, WaitAtLimit: true}
	connection := &Connection{Plan: login, Subject: "private-provider-id", State: ConnectionStateLimited, Account: &ConnectionAccount{Name: "Person", Tenant: "private-tenant"}}
	view := planViewOf(connection, 1000, map[string][]string{PlanIdGrok: {HarnessModelsCodex}, PlanIdChatGpt: {HarnessModelsClaudeCode}})
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), "private-") || !slices.Equal(view.Harnesses, []string{HarnessModelsCodex}) || view.Account != "Person" ||
		!view.WaitAtLimit || view.Limit == nil || view.Limit.ResetAtMs != 0 || view.Limit.RetryAtMs != 1234 {
		t.Fatalf("view %s, %v", raw, err)
	}
	if after := planViewOf(connection, 1234, nil); after.State != ConnectionStateActive || after.Limit != nil {
		t.Fatalf("a limit whose time has come: %+v", after)
	}
	if err := PlanControlError(errors.New("a provider text containing a credential")); err != ErrPlanSigninRefused {
		t.Fatalf("unexpected control error %v", err)
	}
}

// Plans that can't be read while their vault or its store is out of reach are refused nothing, and no text beside that is
// told.
func TestPlanControlErrorSaysThatTheVaultIsOutOfReach(t *testing.T) {
	private := errors.New("a provider text containing a credential")
	for _, waiting := range []error{ErrRecordVaultNotReady, ErrRecordVaultKeyWaiting, ErrStorageStoreUnreachable, ErrEvsHolderOffline} {
		if err := PlanControlError(fmt.Errorf("%w: %w", waiting, private)); err != waiting {
			t.Errorf("%v is told as %v", waiting, err)
		}
	}
	// it may have been done, which no try again is offered for
	if told := PlanControlError(fmt.Errorf("%w: %w", ErrEvsHolderOffline, context.DeadlineExceeded)); told != context.DeadlineExceeded {
		t.Errorf("a call that ran out of time is told as %v", told)
	}
	if told := PlanControlError(fmt.Errorf("%w: %w", ErrEvsHolderOffline, errAnswerLost)); told != ErrPlanSigninRefused {
		t.Errorf("a lost answer is told as %v", told)
	}
}

// Neither another plan nor a second attempt can consume this confirmation.
func TestPlanSecondAccountDecisionIsBoundAndSingleUse(t *testing.T) {
	plans := &sidecarPlans{}
	page := &PlanPresentation{Id: PlanIdGrok, Standing: "A", New: "B"}
	answer, err := plans.askPlanAccount(t.Context(), page, func(name string, value any) error {
		if name != DaemonNotifyPlanSignin || value != page || page.Confirmation == "" {
			t.Fatal("missing account confirmation")
		}
		if plans.answerPlanAccount(PlanIdChatGpt, page.Confirmation, true) == nil {
			t.Fatal("another plan consumed the confirmation")
		}
		return plans.answerPlanAccount(page.Id, page.Confirmation, true)
	})
	if err != nil || answer != "replace" || plans.answerPlanAccount(page.Id, page.Confirmation, true) == nil {
		t.Fatalf("answer %q, %v", answer, err)
	}
	confirmed := false
	err = confirmPlanAccount(t.Context(), page.Id, &PlanSecondAccountError{PlanId: page.Id, Standing: page.Standing, New: page.New}, func(view *PlanPresentation) (string, error) {
		if view.Standing != "A" || view.New != "B" {
			t.Fatal("missing account names")
		}
		return "yes", nil
	}, func(context.Context, SidecarActOrigin) (*PlanSigninResult, error) { confirmed = true; return nil, nil })
	if !errors.Is(err, ErrConnectDeclined) || confirmed {
		t.Fatalf("unexpected replacement, %v", err)
	}
}

// No control mode of the container exposes a plan or stream method.
func TestPlanEnclaveContainerSeesNoToken(t *testing.T) {
	for _, mode := range []string{DaemonModeMcp, DaemonModeControl, DaemonModeHook} {
		for _, method := range DaemonPlanMethods() {
			if enclaveContainerSocketMethodAllowed(mode, method.Name) {
				t.Fatalf("%s accepted %s", mode, method.Name)
			}
		}
		if enclaveContainerSocketMethodAllowed(mode, enclaveModelTarget) {
			t.Fatal("container accepted relay")
		}
	}
}
