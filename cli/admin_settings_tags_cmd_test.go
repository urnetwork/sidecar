// ur admin settings --feature=implicit_tag_owners (admin_settings_tags_cmd.go; QD-1754, QD-1801): the tags are printed
// before the question, a no sends no activation, and a yes sends the one review that was shown, confirmed. The daemon asks
// again only while it has no verified head.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A stand-in daemon's review methods over a settings show, and what each was sent.
type testUrAdminSettingsTagsStand struct {
	show   *urAdminSettingsReply
	review *sidecar.ImplicitTagInventoryPreview

	stateLock sync.Mutex
	calls     []string
	activated []*urAdminSettingsParams
}

func (self *testUrAdminSettingsTagsStand) sent() ([]string, []*urAdminSettingsParams) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.activated)
}

func testUrAdminSettingsTagsCli(t *testing.T, stand *testUrAdminSettingsTagsStand) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	method := func(name string, confirm bool, answer func(params *urAdminSettingsParams) any) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urAdminSettingsParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			stand.stateLock.Lock()
			defer stand.stateLock.Unlock()
			stand.calls = append(stand.calls, name)
			if confirm {
				if !call.Confirmed {
					return nil, errors.New("not confirmed")
				}
				stand.activated = append(stand.activated, params)
			}
			return answer(params), nil
		}}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, each := range []*sidecar.DaemonMethod{
			method(urMethodAdminSettingsShow, false, func(params *urAdminSettingsParams) any { return stand.show }),
			method(urMethodAdminSettingsTags, false, func(params *urAdminSettingsParams) any { return stand.review }),
			method(urMethodAdminSettingsTagsActivate, true, func(params *urAdminSettingsParams) any { return stand.review }),
		} {
			if err := daemon.RegisterMethod(each); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	return cli, stdout, stderr
}

func TestUrAdminSettingsTagsActivatesOnlyTheReviewShown(t *testing.T) {
	server, enclave := sidecar.NewId(), sidecar.NewId()
	// with the feature on as with it off: a change of the tags is reviewed anew
	for _, on := range []bool{false, true} {
		stand := &testUrAdminSettingsTagsStand{
			show: &urAdminSettingsReply{Features: []*sidecar.AuthFeatureStatus{
				{Name: "implicit_tag_owners", On: on, Implemented: true, Supported: true, SupportKnown: true},
			}},
			review: &sidecar.ImplicitTagInventoryPreview{
				ConfigVersion: 7, ReviewSha256: strings.Repeat("ab", 32), Dormant: true,
				Direct:   []sidecar.ImplicitTagInventoryEntry{{Name: "server", AtomId: server}},
				Reserved: []sidecar.ImplicitTagInventoryEntry{{Name: "enclave", AtomId: enclave}},
			},
		}
		cli, stdout, stderr := testUrAdminSettingsTagsCli(t, stand)
		args := []string{"ur", "admin", "settings", "--feature=implicit_tag_owners"}
		if code := cli.main(t.Context(), args); code != urExitFailed {
			t.Fatalf("with no terminal: exit %d", code)
		}
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
		if code := cli.main(t.Context(), args); code != urExitFailed || !strings.Contains(stderr.String(), "nothing was signed") {
			t.Fatalf("on a no: exit %d, %s", code, stderr.String())
		}
		if _, activated := stand.sent(); len(activated) != 0 {
			t.Fatalf("unconfirmed, it activated %d times", len(activated))
		}
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("on a yes: exit %d, %s", code, stderr.String())
		}
		if _, activated := stand.sent(); len(activated) != 1 || *activated[0] != (urAdminSettingsParams{ReviewSha256: stand.review.ReviewSha256}) {
			t.Fatalf("on a yes it sent %+v", activated)
		}
		for _, words := range []string{"tag:server " + server.String(), "own authorizers:\n  tag:enclave " + enclave.String(), "keeps a policy document", "is filed"} {
			if !strings.Contains(stdout.String(), words) {
				t.Errorf("it printed no %q:\n%s", words, stdout.String())
			}
		}
	}
}

// Nothing is asked where no tag would be listed or the services do not take the feature.
func TestUrAdminSettingsTagsAsksNothingItCannotActivate(t *testing.T) {
	for _, supported := range []bool{false, true} {
		stand := &testUrAdminSettingsTagsStand{
			show: &urAdminSettingsReply{Features: []*sidecar.AuthFeatureStatus{
				{Name: "implicit_tag_owners", Implemented: true, Supported: supported, SupportKnown: true},
			}},
			review: &sidecar.ImplicitTagInventoryPreview{ReviewSha256: strings.Repeat("ab", 32)},
		}
		cli, _, stderr := testUrAdminSettingsTagsCli(t, stand)
		cli.openTty = func() (urTty, error) { return nil, errors.New("asked") }
		if code := cli.main(t.Context(), []string{"ur", "admin", "settings", "--feature=implicit_tag_owners"}); code == urExitOk ||
			strings.Contains(stderr.String(), "asked") || !strings.Contains(stderr.String(), "nothing was signed") {
			t.Errorf("supported %t: exit %d, %s", supported, code, stderr.String())
		}
		if calls, _ := stand.sent(); slices.Contains(calls, urMethodAdminSettingsTags) != supported {
			t.Errorf("supported %t: it sent %v", supported, calls)
		}
	}
}

// A person's confirmed control call alone runs the activation, and the review signs nothing.
func TestUrAdminSettingsTagsActivationIsConfirmOnly(t *testing.T) {
	confirmed := map[string]bool{}
	for _, method := range urAdminSettingsTagsMethods(&urDaemonNetwork{daemon: &sidecar.Daemon{}}, defaultUrAdminSettingsTagsSettings()) {
		confirmed[method.Name] = method.Confirm
	}
	if len(confirmed) != 2 || !confirmed[urMethodAdminSettingsTagsActivate] || confirmed[urMethodAdminSettingsTags] {
		encoded, _ := json.Marshal(confirmed)
		t.Errorf("the methods' confirmations: %s", encoded)
	}
	if methods := urAdminSettingsTagsMethods(&testUrDaemonTarget{}, defaultUrAdminSettingsTagsSettings()); len(methods) != 0 {
		t.Error("a target with no network serves the review")
	}
}

func TestUrAdminSettingsTagsAsksAgainOnlyForAnUnreadableHead(t *testing.T) {
	settings := &urAdminSettingsTagsSettings{ReviewTimeout: time.Minute, ReviewRetry: time.Millisecond}
	unavailable := fmt.Errorf("following: %w", sidecar.ErrConfigHeadUnavailable)
	for _, c := range []struct {
		name    string
		answers []error
		want    error
	}{
		{name: "a head that comes", answers: []error{unavailable, unavailable, nil}},
		{name: "a stale review", answers: []error{unavailable, sidecar.ErrImplicitTagReviewStale}, want: sidecar.ErrImplicitTagReviewStale},
		{name: "another member's device", answers: []error{sidecar.ErrServiceSettingsSigner}, want: sidecar.ErrServiceSettingsSigner},
	} {
		asked := 0
		_, err := awaitUrAdminSettingsTags(t.Context(), settings, func(context.Context) (*sidecar.ImplicitTagInventoryPreview, error) {
			answer := c.answers[asked]
			asked++
			return &sidecar.ImplicitTagInventoryPreview{}, answer
		})
		if asked != len(c.answers) || !errors.Is(err, c.want) {
			t.Errorf("%s: asked %d times, %v", c.name, asked, err)
		}
	}
	// a head that never comes ends with that refusal
	settings.ReviewTimeout = time.Millisecond
	if _, err := awaitUrAdminSettingsTags(t.Context(), settings, func(context.Context) (*sidecar.ImplicitTagInventoryPreview, error) {
		return nil, unavailable
	}); !errors.Is(err, sidecar.ErrConfigHeadUnavailable) {
		t.Errorf("a head that never comes: %v", err)
	}
}
