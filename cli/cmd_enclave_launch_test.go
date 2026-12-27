// Exercise real docopt parsing, local daemon calls and a synthetic terminal.
// A no, a changed quote or an unavailable terminal must leave no effect.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A member device with a single verified offer and a synthetic disclosure.
type testUrEnclaveLaunch struct {
	testUrEnclaveResolver
	networkId sidecar.Id
	ask       bool
	refused   error
	badAmount bool
	// How long a launched machine takes to prove itself.
	bootTime time.Duration
	// Whether a launch needs a signed-in program's key, the bounds of the relay it comes through, nil for the defaults,
	// and the relay.
	needsKey    bool
	keySettings *sidecar.EnclaveKeyRelaySettings
	keyRelay    *sidecar.EnclaveKeyRelay
	quotes      atomic.Int32
	lists       atomic.Int32

	stateLock    sync.Mutex
	acknowledged bool
	launched     *sidecar.EnclaveLaunchReview
	key          string
}

// The caller is the person at the synthetic terminal.
func (self *testUrEnclaveLaunch) enclaveKeyRelay(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.EnclaveKeyRelay, error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return self.keyRelay, nil
}

// The key the last indexer enrolled with, empty for none.
func (self *testUrEnclaveLaunch) indexerKey() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.key
}

// Only the selected network accepts the request.
func (self *testUrEnclaveLaunch) enclaveLauncher(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveLauncher, error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	if self.refused != nil {
		return nil, self.refused
	}
	return self, nil
}

// The device chooses the room from its own observations.
func (self *testUrEnclaveLaunch) IndexerShape(context.Context) (string, error) {
	return "cpu-2s", nil
}

// Only the selected network can supply a room. A client cannot set the count.
func TestUrEnclaveIndexerShape(t *testing.T) {
	target := &testUrEnclaveLaunch{}
	daemon := target.daemon(t)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	answer := &struct {
		Shape string `json:"indexer_shape"`
	}{}
	if err := cli.callDaemon(t.Context(), urEnclaveIndexerShapeMethod, map[string]string{"network": "work"}, false, answer); err != nil || answer.Shape != "cpu-2s" {
		t.Fatal(answer, err)
	}
	for _, params := range []map[string]any{{"network": "other"}, {"network": "work", "mailbox_count": 1}} {
		if err := cli.callDaemon(t.Context(), urEnclaveIndexerShapeMethod, params, false, answer); err == nil {
			t.Fatal("accepted an invalid shape request", params)
		}
	}
}

// A stopped enclave has a keeper. A new indexer defaults to a month too.
func (self *testUrEnclaveLaunch) Plan(ctx context.Context, spec sidecar.EnclaveLaunchSpec) (*sidecar.EnclaveLaunchReview, error) {
	self.quotes.Add(1)
	review := &sidecar.EnclaveLaunchReview{
		NetworkId: self.networkId, EnclaveId: self.id, Incarnation: 1,
		Name: spec.Name, Role: spec.Role, Shape: spec.Shape, Egress: spec.Egress, Store: spec.Store,
		Provider: sidecar.EnclaveProviderCathedral, HourNanoUsd: 6_000_000, DisclosureVersion: 2, NeedsDisclosure: self.ask,
	}
	if spec.StartId != (sidecar.Id{}) {
		if spec.StartId != self.id {
			return nil, sidecar.ErrEnclaveLaunchChanged
		}
		review.Keeper, review.Incarnation, review.Shape = true, 3, "cpu-1"
	}
	if review.Role == "" {
		review.Role = "agents"
	}
	if review.Egress == "" {
		review.Egress = "auto"
	}
	review.ReserveMonth = sidecar.ComputeEnclaveReserveOn(spec.ReserveMonth, review.Role == "indexer", review.Keeper)
	if review.ReserveMonth {
		review.ReserveNanoUsd = 4_320_000_000
	}
	review.NeedsKey = self.needsKey
	if self.badAmount {
		review.ReserveNanoUsd++
	}
	return review, nil
}

// The acknowledgment must have arrived before the confirmed launch.
func (self *testUrEnclaveLaunch) Launch(ctx context.Context, spec sidecar.EnclaveLaunchSpec, review sidecar.EnclaveLaunchReview, origin sidecar.SidecarActOrigin) error {
	select {
	case <-time.After(self.bootTime):
	case <-ctx.Done():
		return ctx.Err()
	}
	key := &struct {
		AuthKey string `json:"auth_key"`
	}{}
	if review.NeedsKey {
		// step 7: the admitted incarnation's key, as the provisioner asks for it
		command, err := sidecar.EnclaveIndexerKeyCommand(review.EnclaveId, nil)
		if err != nil {
			return err
		}
		body, err := self.keyRelay.RunAdminCommand(ctx, command)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(body, key); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if origin != sidecar.SidecarActConfirmed || (self.ask && !self.acknowledged) || review.EnclaveId != self.id || self.launched != nil {
		return errors.New("unexpected launch")
	}
	self.launched, self.key = &review, key.AuthKey
	return nil
}

// A stable snapshot after a control call.
func (self *testUrEnclaveLaunch) result() (*sidecar.EnclaveLaunchReview, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.launched, self.acknowledged
}

// Register only the methods the test needs, with a local disclosure replacing
// the signed catalog's text and the member's device recording the acknowledgment.
func (self *testUrEnclaveLaunch) daemon(t *testing.T) *testUrDaemon {
	t.Helper()
	self.id, self.networkId = sidecar.NewId(), sidecar.NewId()
	self.keyRelay = sidecar.NewEnclaveKeyRelay(sidecar.DefaultSidecarSettings().Clock, self.keySettings)
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := append(urEnclaveLaunchMethods(self), urEnclaveResolveMethods(self)...)
		methods = append(methods, urEnclaveKeyMethods(self)...)
		methods = append(methods, &sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodComputeDisclosureList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				view := &sidecar.ComputeDisclosureView{
					Id: sidecar.EnclaveCathedralDisclosureId, Version: 2, Asks: true,
					Scope: sidecar.ComputeDisclosureScopePerson, Summary: "The operator can read the room.",
				}
				return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{view}}, nil
			},
		})
		for _, method := range []string{sidecar.DaemonMethodComputeDisclosureOpen, sidecar.DaemonMethodComputeDisclosureAck} {
			methods = append(methods, &sidecar.DaemonMethod{
				Name: method, Confirm: true,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &sidecar.DaemonComputeDisclosureActParams{}
					if err := decodeUrParams(call, params); err != nil || params.Id != sidecar.EnclaveCathedralDisclosureId ||
						params.Network != "work" || params.Version != 2 || !call.Confirmed {
						return nil, sidecar.ErrDisclosureChanged
					}
					if method == sidecar.DaemonMethodComputeDisclosureAck {
						self.stateLock.Lock()
						self.acknowledged = true
						self.stateLock.Unlock()
					}
					return &sidecar.DaemonComputeDisclosureActReply{}, nil
				},
			})
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// The same text on stdin cannot confirm either act. The disclosure, price and
// default indexer month are all visible on the terminal before a yes.
func TestUrEnclaveCreateAsksDisclosureOnTty(t *testing.T) {
	target := &testUrEnclaveLaunch{ask: true}
	daemon := target.daemon(t)
	args := []string{"ur", "enclave", "create", "studio", "--provider=cathedral", "--shape=cpu-1", "--role=indexer", "--network=work"}
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("I understand\ny\n")
	if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(stderr.String(), "disclosure") {
		t.Fatal("missing terminal", code, stderr.String())
	}
	if launch, ack := target.result(); launch != nil || ack {
		t.Fatal("stdin reached an acknowledgment or a launch")
	}
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{sidecar.HarnessDisclosureAcknowledgment, "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatal("confirmed create", code, stderr.String())
	}
	launch, ack := target.result()
	if !ack || launch == nil || !launch.ReserveMonth || !strings.Contains(stdout.String(), "30 days") {
		t.Fatal("missing acknowledgment or month", launch, ack, stdout.String())
	}
	for _, clue := range []string{"The operator can read the room", sidecar.EnclaveCathedralBadge, "password reset", "$0.006 an hour", "$4.32", "Request approval"} {
		if !strings.Contains(tty.written.String(), clue) {
			t.Fatalf("missing %q in %q", clue, tty.written.String())
		}
	}
}

// The keeper default can be turned off, and the first no files no approval.
func TestUrEnclaveStartSavedIdAndMonthChoice(t *testing.T) {
	target := &testUrEnclaveLaunch{}
	daemon := target.daemon(t)
	args := []string{"ur", "enclave", "start", "studio", "--no-reserve-month", "--network=work"}
	for _, answer := range []string{"n", "y"} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatal("start", answer, code, stderr.String())
		}
		launch, _ := target.result()
		if !strings.Contains(tty.written.String(), "No month reserved") || !strings.Contains(stdout.String(), "No month reserved") {
			t.Fatal("the opt-out was not shown", tty.written.String(), stdout.String())
		}
		if answer == "n" {
			if launch != nil {
				t.Fatal("a no requested approval")
			}
		} else if launch == nil || launch.EnclaveId != target.id || launch.Incarnation != 3 || launch.ReserveMonth {
			t.Fatal("wrong start", launch)
		}
	}
}

// A response from the daemon with a different quote is refused before prompting.
// The mutually exclusive options are also rejected by the real command parser.
func TestUrEnclaveUsage(t *testing.T) {
	target := &testUrEnclaveLaunch{badAmount: true}
	daemon := target.daemon(t)
	for _, args := range [][]string{
		{"ur", "enclave", "create", "studio", "--shape=cpu-1", "--network=work"},
		{"ur", "enclave", "create", "studio", "--provider=cathedral", "--network=work"},
		{"ur", "enclave", "start", "studio", "--reserve-month", "--no-reserve-month", "--network=work"},
		{"ur", "enclave", "create", "studio", "--provider=cathedral", "--shape=cpu-1", "--reserve-month", "--network=work"},
	} {
		cli, _, _ := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code == urExitOk || tty.written.Len() != 0 {
			t.Fatal("an invalid request reached approval", args, code, tty.written.String())
		}
	}
}

// Refusals from the member device are preserved and precede any terminal prompt.
func TestUrEnclaveNoProvider(t *testing.T) {
	for _, refusal := range []error{
		&sidecar.EnclaveNoProviderError{Gates: []string{"G-PROV-cathedral"}},
		sidecar.ErrEnclaveIndexerAdmin, sidecar.ErrHarnessPersonOnly,
	} {
		target := &testUrEnclaveLaunch{refused: refusal}
		daemon := target.daemon(t)
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "enclave", "create", "studio", "--provider=cathedral", "--shape=cpu-1", "--role=indexer", "--network=work"}
		if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(stderr.String(), refusal.Error()) || tty.written.Len() != 0 {
			t.Fatal("refusal", refusal, code, stderr.String())
		}
	}
}

// A paired catalog has an Intel machine and an AMD machine in reverse order.
func (self *testUrEnclaveLaunch) Machines(ctx context.Context) ([]*sidecar.EnclaveShape, error) {
	self.lists.Add(1)
	return []*sidecar.EnclaveShape{
		{Provider: "intel-offer", ShapeId: "cpu-4", Cpu: sidecar.ComputePolicyCpuTdx, Label: "A1", RegionClaim: "Finland", HourNanoUsd: 8_000_000},
		{Provider: "amd-offer", ShapeId: "cpu-2", Cpu: sidecar.ComputePolicyCpuSnp, Label: "AP", HourNanoUsd: 8_000_000},
	}, nil
}

// Even a working terminal cannot turn this read into a purchase or use
// a disclosure acknowledgment. No launch option is legal on the read.
func TestEnclaveCreateListsAmdFirst(t *testing.T) {
	target := &testUrEnclaveLaunch{ask: true}
	daemon := target.daemon(t)
	for _, extra := range []string{"", "studio", "--shape=cpu-4", "--provider=amd-offer", "--store", "--role=indexer",
		"--egress=none", "--reserve-month", "--no-reserve-month", "--confirm"} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{sidecar.HarnessDisclosureAcknowledgment, "y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "enclave", "create", "--machines", "--network=work"}
		if extra != "" {
			args = append(args, extra)
		}
		code := cli.main(t.Context(), args)
		if (code == urExitOk) != (extra == "") || tty.written.Len() != 0 {
			t.Fatal(extra, code, stderr.String())
		}
		if extra == "" {
			text := stdout.String()
			amd, intel := strings.Index(text, "AMD SEV-SNP  AP"), strings.Index(text, "Intel TDX  A1")
			if !strings.Contains(text, "anonymous holder") || !strings.Contains(text, "Finland") || !strings.Contains(text, "an hour") || !strings.Contains(text, "everything your devices hold") || amd < 0 || intel <= amd || !strings.Contains(text, "amd-offer  cpu-2") {
				t.Fatal("wrong machine order or label", text)
			}
		}
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	var reply []*sidecar.EnclaveShape
	if err := cli.callDaemon(t.Context(), urEnclaveMachinesMethod, &urEnclaveOfferParams{Network: "work"}, true, &reply); err == nil {
		t.Fatal("a confirmation reached the catalog")
	}
	if launch, ack := target.result(); launch != nil || ack || target.quotes.Load() != 0 || target.lists.Load() != 1 {
		t.Fatal("listing reached the purchase or disclosure paths", launch, ack, target.quotes.Load(), target.lists.Load())
	}
}

// The no-shape form asks the device for its current network's room,
// then shows the ordinary price and separate confirmation for that shape.
func TestUrEnclaveCreateIndexerUsesVerifiedShape(t *testing.T) {
	target := &testUrEnclaveLaunch{}
	daemon := target.daemon(t)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), []string{"ur", "enclave", "create", "studio", "--provider=cathedral", "--role=indexer", "--network=work"})
	launch, _ := target.result()
	if code != urExitOk || launch == nil || launch.Shape != "cpu-2s" || !strings.Contains(tty.written.String(), "cpu-2s") {
		t.Fatal(code, launch, stderr.String(), tty.written.String())
	}
}

// A single priced seller is still the person's choice. The named
// comparison cannot consume an approval or start a quote.
func TestUrEnclaveHolderNoDefault(t *testing.T) {
	target := &testUrEnclaveLaunch{ask: true}
	daemon := target.daemon(t)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{sidecar.HarnessDisclosureAcknowledgment, "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), []string{"ur", "enclave", "create", "studio", "--shape=cpu-4", "--network=work"})
	words := stdout.String()
	if code == urExitOk || !strings.Contains(stderr.String(), "--provider") || strings.Contains(words, "amd-offer") ||
		!strings.Contains(words, "intel-offer") || !strings.Contains(words, "Finland") || !strings.Contains(words, "anonymous holder") {
		t.Fatal(code, words, stderr.String())
	}
	if launch, ack := target.result(); launch != nil || ack || target.quotes.Load() != 0 || target.lists.Load() != 1 || tty.written.Len() != 0 {
		t.Fatal("implicit purchase or quote", launch, ack, target.quotes.Load(), target.lists.Load(), tty.written.String())
	}
}

// The member sees the holder's mail exposure on the separate personal
// grant. No offer selection, approval or grant is needed to withdraw it.
func TestUrEnclaveHolderMailboxWarning(t *testing.T) {
	plan := &sidecar.EnclaveMailboxPlan{Consent: sidecar.EnclaveIndexerConsent{Provider: "hippius", Label: "AP"}}
	if notice := urMailIndexerQuestion(plan); !strings.Contains(notice, "every member’s mail") || !strings.Contains(notice, "anonymous holder") {
		t.Fatal(notice)
	}
	plan.Consent.Provider, plan.Consent.Label = sidecar.EnclaveProviderCathedral, ""
	if notice := urMailIndexerQuestion(plan); !strings.Contains(notice, sidecar.EnclaveCathedralBadge) || !strings.Contains(notice, "A computer that replaces it there may") || strings.Contains(notice, "verified") || strings.Contains(notice, "anonymous holder") {
		t.Fatal(notice)
	}
	plan.Revoke = true
	if notice := urMailIndexerQuestion(plan); strings.Contains(notice, "Trust label") || strings.Contains(notice, "anonymous holder") {
		t.Fatal(notice)
	}
}

// A start names the enclave that was asked for, under any number: a first one that never reached the seller is made under
// its own again.
func TestUrEnclaveStartTerms(t *testing.T) {
	id := sidecar.NewId()
	for _, incarnation := range []uint64{0, 1, 2, 7} {
		review := &sidecar.EnclaveLaunchReview{
			NetworkId: sidecar.NewId(), EnclaveId: id, Incarnation: incarnation, Name: "studio", Role: "agents", Shape: "cpu-1", Egress: "auto",
			Provider: sidecar.EnclaveProviderCathedral, HourNanoUsd: 6_000_000, DisclosureVersion: 2,
		}
		if err := urEnclaveLaunchTerms(sidecar.EnclaveLaunchSpec{Name: "studio", StartId: id}, review); (err == nil) != (incarnation != 0) {
			t.Error(incarnation, err)
		}
		if err := urEnclaveLaunchTerms(sidecar.EnclaveLaunchSpec{Name: "studio", StartId: sidecar.NewId()}, review); err == nil {
			t.Error("another enclave's start", incarnation)
		}
	}
}

// A machine that takes longer to boot and prove itself than a call may take still starts, and ur says so (ATTACH-16).
func TestUrEnclaveCreateOutlastsTheCallTimeout(t *testing.T) {
	const callTimeout = 2 * time.Second
	target := &testUrEnclaveLaunch{bootTime: callTimeout + callTimeout/2}
	for _, method := range urEnclaveLaunchMethods(target) {
		if method.Finishes != (method.Name == urEnclaveLaunchMethod) {
			t.Errorf("%s is seen through: %t", method.Name, method.Finishes)
		}
	}
	daemon := target.daemon(t)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = callTimeout
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	code := cli.main(t.Context(), []string{"ur", "enclave", "create", "studio", "--provider=cathedral", "--shape=cpu-1", "--network=work"})
	if launch, _ := target.result(); code != urExitOk || launch == nil || !strings.Contains(stdout.String(), "incarnation 1 started") {
		t.Fatalf("a slow create: %d, %q, %q", code, stdout.String(), stderr.String())
	}
}
