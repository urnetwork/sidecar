package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's two methods over a review that a confirmation ends, and what it was sent.
type testUrSettingsStand struct {
	stateLock sync.Mutex
	review    *sidecar.MemberSettingsReview
	confirmed []*sidecar.DaemonSettingsConfirmParams
}

func (self *testUrSettingsStand) cli(t *testing.T, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{
				Name: sidecar.DaemonMethodSettingsReview,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					return self.review, nil
				},
			},
			{
				Name:    sidecar.DaemonMethodSettingsConfirm,
				Confirm: true,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &sidecar.DaemonSettingsConfirmParams{}
					if err := json.Unmarshal(call.Params, params); err != nil {
						return nil, err
					}
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.confirmed = append(self.confirmed, params)
					self.review = &sidecar.MemberSettingsReview{}
					return self.review, nil
				},
			},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	var tty *testTty
	if ttyLines != nil {
		tty = &testTty{lines: ttyLines}
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

func (self *testUrSettingsStand) answers() []*sidecar.DaemonSettingsConfirmParams {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.confirmed)
}

func newTestUrSettingsStand() (*testUrSettingsStand, sidecar.Id) {
	phone := sidecar.NewId()
	return &testUrSettingsStand{review: &sidecar.MemberSettingsReview{
		PassedOver: []*sidecar.MemberHarnessConfigPassedOver{{SidecarId: phone, TimeMillis: 1766448000000}},
		Unconfirmed: []*sidecar.MemberHarnessConfigUnconfirmed{
			{Name: "approvals", Value: json.RawMessage(`{"mode":"ask"}`), Reason: sidecar.MemberSettingReset},
			{Name: "instructions", Value: json.RawMessage(`"Ask first."`), SidecarId: &phone, Theirs: json.RawMessage(`"Push at once."`), Reason: sidecar.MemberSettingOther},
			{Name: "models.allow", Value: json.RawMessage(`["local-*"]`), SidecarId: &phone, Ask: true, Reason: sidecar.MemberSettingWritten},
			{Name: "models.egress", Value: json.RawMessage(`{"default":"auto:de"}`), Theirs: json.RawMessage(`{"default":"auto:fr"}`), SidecarId: &phone, Ask: true, Reason: sidecar.MemberSettingUnclear},
			{Name: "models.sign_in_mail", Reason: sidecar.MemberSettingReset},
			{Name: "models.tee_only", Ask: true, Reason: sidecar.MemberSettingUnread},
		},
		NotUsed: []*sidecar.MemberSettingNotUsed{{Name: "models.default", Value: json.RawMessage(`"local-gemma-4-e4b-off"`), SidecarId: phone}},
	}}, phone
}

// The daemon holds the read and the Confirm method, and the native host relays neither.
func TestUrDaemonRegistersSettingsMethods(t *testing.T) {
	confirms := map[string]bool{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{}, osKeyStoreKeyFile, nil) {
		if method.Name == sidecar.DaemonMethodSettingsReview || method.Name == sidecar.DaemonMethodSettingsConfirm {
			confirms[method.Name] = method.Confirm
			if !method.Network || slices.Contains(nativeHostRelayedMethods, method.Name) {
				t.Errorf("%s: %+v", method.Name, method)
			}
		}
	}
	if len(confirms) != 2 || confirms[sidecar.DaemonMethodSettingsReview] || !confirms[sidecar.DaemonMethodSettingsConfirm] {
		t.Fatalf("registered: %v", confirms)
	}
}

// ur settings says which device's settings aren't used, what counts until the person answers and why each waits, once a
// reason, also for a setting nobody changed.
func TestUrSettingsShowsWhatWaits(t *testing.T) {
	stand, phone := newTestUrSettingsStand()
	cli, output, _ := stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "settings"}); code != urExitOk {
		t.Fatalf("%d %s", code, output.stderr)
	}
	for _, want := range []string{
		"Settings from " + phone.String() + " aren't used since it was removed. It changed them last on 2025-12-23.",
		"Set on " + phone.String() + ", which was removed. It holds until you confirm it.\n  models.allow  [\"local-*\"]\n",
		"so this is back at its strict value, even if it wasn't changed there.\n  approvals  {\"mode\":\"ask\"}\n  models.sign_in_mail  the default\n",
		"a stricter value may be missing here.\n  models.tee_only  the default\n",
		"neither value is clearly the stricter one.\n  models.egress  {\"default\":\"auto:de\"}, there {\"default\":\"auto:fr\"}\n",
		"No model is used until you confirm models.allow, models.egress, models.tee_only.",
		"instructions  yours stay in use", "aren't used any more. Set them again where you want them:\n  models.default  \"local-gemma-4-e4b-off\"\n",
	} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("without %q: %s", want, output.stdout)
		}
	}
	if strings.Contains(output.stdout.String(), "at once") {
		t.Errorf("the other text is printed as if it counted: %s", output.stdout)
	}
	stand.review.Unconfirmed = stand.review.Unconfirmed[3:4]
	cli, output, _ = stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "settings"}); code != urExitOk || !strings.Contains(output.stdout.String(), "Models on this device go on.") {
		t.Errorf("with the way out alone open: %d %s", code, output.stdout)
	}
}

// The answer is taken on the terminal alone, with the values shown there: none without one, none on a no, and a name
// nobody asks about is refused.
func TestUrSettingsConfirmNeedsTty(t *testing.T) {
	stand, _ := newTestUrSettingsStand()
	cli, output, _ := stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "settings", "confirm"}); code == urExitOk || len(stand.answers()) != 0 {
		t.Fatalf("without a terminal: %d, %s", code, output.stdout)
	}
	cli, output, _ = stand.cli(t, "no")
	if code := cli.main(t.Context(), []string{"ur", "settings", "confirm"}); code != urExitOk || len(stand.answers()) != 0 || !strings.Contains(output.stdout.String(), "nothing changed") {
		t.Fatalf("on a no: %d, %s", code, output.stdout)
	}
	cli, output, _ = stand.cli(t, "yes")
	if code := cli.main(t.Context(), []string{"ur", "settings", "confirm", "models.mcp_mail"}); code == urExitOk || len(stand.answers()) != 0 {
		t.Fatalf("a setting nobody asks about: %d, %s", code, output.stdout)
	}
	cli, output, tty := stand.cli(t, "yes")
	if code := cli.main(t.Context(), []string{"ur", "settings", "confirm", "models.allow", "models.tee_only"}); code != urExitOk {
		t.Fatalf("on a yes: %d %s", code, output.stderr)
	}
	if shown := tty.written.String(); !strings.Contains(shown, `models.allow  ["local-*"]`) || !strings.Contains(shown, "models.tee_only  the default") {
		t.Errorf("shown on /dev/tty: %q", shown)
	}
	sent := stand.answers()
	if len(sent) != 1 || len(sent[0].Answers) != 2 || sent[0].Answers[0].Name != "models.allow" || string(sent[0].Answers[0].Value) != `["local-*"]` ||
		sent[0].Answers[1].Name != "models.tee_only" || sent[0].Answers[1].Value != nil {
		t.Fatalf("sent: %+v", sent)
	}
	if !strings.Contains(output.stdout.String(), "No setting waits for you.") {
		t.Errorf("after the answer: %s", output.stdout)
	}
}

// A run's question is answered with what the daemon says waits: a value it doesn't show is never written, however the
// question came to carry it.
func TestUrHarnessConfirmsOnlyWhatTheDaemonShows(t *testing.T) {
	stand, _ := newTestUrSettingsStand()
	cli, _, _ := stand.cli(t)
	view := &urHarnessView{cli: cli, person: true}
	ask := func(purpose sidecar.HarnessUiPurpose, value string, settings ...*sidecar.MemberHarnessConfigUnconfirmed) {
		view.confirmSettings(t.Context(), &sidecar.HarnessUiRequest{Id: "q", Purpose: purpose, Facts: &sidecar.HarnessUiFacts{Settings: settings}},
			&sidecar.HarnessUiResponse{Id: "q", Value: &value})
	}
	shown := &sidecar.MemberHarnessConfigUnconfirmed{Name: "models.allow", Value: json.RawMessage(`["local-*"]`)}
	ask(sidecar.HarnessUiPurposeSettings, sidecar.HarnessSettingsStop, shown)
	ask(sidecar.HarnessUiPurposeModel, sidecar.HarnessSettingsConfirmed, shown)
	ask(sidecar.HarnessUiPurposeSettings, sidecar.HarnessSettingsConfirmed, &sidecar.MemberHarnessConfigUnconfirmed{Name: "models.allow", Value: json.RawMessage(`["*"]`)},
		&sidecar.MemberHarnessConfigUnconfirmed{Name: "approvals", Value: json.RawMessage(`{"mode":"auto"}`)})
	if sent := stand.answers(); len(sent) != 0 {
		t.Fatalf("written: %+v", sent)
	}
	ask(sidecar.HarnessUiPurposeSettings, sidecar.HarnessSettingsConfirmed, shown, &sidecar.MemberHarnessConfigUnconfirmed{Name: "approvals", Value: json.RawMessage(`{"mode":"auto"}`)})
	if sent := stand.answers(); len(sent) != 1 || len(sent[0].Answers) != 1 || sent[0].Answers[0].Name != "models.allow" {
		t.Fatalf("written: %+v", sent)
	}
}
