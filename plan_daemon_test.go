//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The desktop plan controls are deliberately confined to control mode.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Every mutating method must itself refuse an unconfirmed call, even when
// invoked directly rather than through the daemon's mode dispatch.
func TestPlanMethodsNotForMcpOrSocket(t *testing.T) {
	methods := DaemonPlanMethods()
	if len(methods) != 11 {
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

// Only the local grant decides which harness may make a call. Remote
// reports are read-only and the absence of a local seal stays visible.
func TestPlanListNeverOpensAnAccount(t *testing.T) {
	me, other := NewId(), NewId()
	login := &PlanLogin{Id: PlanIdGrok, Egress: ModelEgressDevice, LimitedUntilMs: 1234, WaitAtLimit: true,
		Reports: []PlanGatewayReport{{DeviceId: me, Harnesses: []string{HarnessModelsClaudeCode}}, {DeviceId: other, Harnesses: []string{HarnessModelsCodex}}}}
	view := planViewOf(&Connection{Plan: login, Subject: "private-provider-id", State: ConnectionStateLimited, Account: &ConnectionAccount{Name: "Person", Tenant: "private-tenant"}}, me, nil)
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), "private-") || len(view.Harnesses) != 0 || len(view.Reports) != 1 || view.Reports[0].DeviceId != other ||
		view.Account != "Person" || view.Waiting != ErrPlanWaitingForDevice.Error() || view.Limit == nil || !view.Limit.Wait || view.Limit.ResetAtMs != 1234 {
		t.Fatalf("view %s, %v", raw, err)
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

// A person whose plan the company does not let in, or whose sign-in got no answer, is not told that only a person signs
// in. The words cross the control socket as text and come back as the same error, and no other text does.
func TestPlanControlErrorSaysWhatTheCompanyAnswered(t *testing.T) {
	secret := errors.New("a provider text containing a credential")
	for _, c := range []struct{ err, want error }{
		{err: planRefusal(PlanCodeNotAllowed, PlanIdGrok, secret, "a tier"), want: ErrPlanTierRefused},
		{err: planRefusal(PlanCodeUnreachable, PlanIdGrok, secret, "no answer"), want: ErrPlanSigninUnanswered},
		{err: fmt.Errorf("%w: %w", ErrPlanSigninUnkept, errConnectionVersionless), want: ErrPlanSigninUnkept},
		{err: fmt.Errorf("%w: %w", ErrPlanSigninUnheard, ErrEvsFormat2GateUnknown), want: ErrPlanSigninUnheard},
		{err: fmt.Errorf("%w: another", ErrPlanAccountMismatch), want: ErrPlanAccountMismatch},
		{err: planRefusal(PlanCodeOff, PlanIdGrok, secret, "off"), want: ErrPlanSigninRefused},
		// what ends an act of the person's own on their own device, and has nothing to do with who asked
		{err: ErrConnectionDisconnectChanged, want: ErrPlanLoginChanged},
		{err: fmt.Errorf("%w: %w", errDeviceSealConflict, &EvsError{Status: http.StatusConflict}), want: ErrPlanLoginChanged},
		{err: ErrPlanLoginStands, want: ErrPlanLoginStands},
		{err: fmt.Errorf("%w: %w", ErrPlanDiscovery, secret), want: ErrPlanDiscovery},
		{err: fmt.Errorf("%w: another state", ErrPlanSigninRedirect), want: ErrPlanSigninRedirect},
		{err: ErrPlanSigninSpent, want: ErrPlanSigninSpent},
		{err: fmt.Errorf("a write: %w", &EvsError{Status: http.StatusPreconditionFailed}), want: ErrPlanVaultUnanswered},
		{err: &evsUnsettledPushError{cause: &EvsError{Status: http.StatusServiceUnavailable}}, want: ErrPlanVaultUnanswered},
		{err: &EvsHolderOfflineError{Err: secret}, want: ErrPlanVaultUnanswered},
		{err: &GkmError{Status: http.StatusServiceUnavailable}, want: ErrPlanVaultUnanswered},
		// and what does
		{err: fmt.Errorf("%w: %w", ErrPlanSigninRefused, ErrConnectionRefused), want: ErrPlanSigninRefused},
	} {
		answered := PlanControlError(c.err)
		if answered != c.want || strings.Contains(answered.Error(), "credential") {
			t.Fatalf("%v answers %v, want %v", c.err, answered, c.want)
		}
		if read := PlanControlErrorOf(answered.Error()); read != c.want {
			t.Fatalf("the daemon's %q reads as %v", answered, read)
		}
	}
	if read := PlanControlErrorOf(secret.Error()); read != nil {
		t.Fatalf("another text reads as %v", read)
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

// The person may take longer over the two accounts than any request to the daemon may work (DESIGN.md §5.8).
func TestPlanSecondAccountWaitsForItsPersonPastTheRequestTimeout(t *testing.T) {
	plans := &sidecarPlans{}
	page := &PlanPresentation{Id: PlanIdGrok, Standing: "A", New: "B"}
	clock := newPresenceActTestClock()
	timeout := DefaultSidecarSettings().LocalSettings.RequestTimeout
	ctx, cancel := WithRequestTimeout(t.Context(), clock, timeout)
	defer cancel()
	answer, err := plans.askPlanAccount(ctx, page, func(string, any) error {
		clock.advance(2 * timeout)
		if err := ctx.Err(); err != nil {
			return err
		}
		return plans.answerPlanAccount(page.Id, page.Confirmation, true)
	})
	if err != nil || answer != "replace" {
		t.Fatalf("a decision its person took %s over: %q, %v", 2*timeout, answer, err)
	}
	// what the request does after the person answered is its own work again
	clock.advance(timeout)
	if err := ctx.Err(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the request goes on past its timeout after the wait: %v", err)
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
