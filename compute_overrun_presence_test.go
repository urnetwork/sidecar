//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// In a browser a provider's stop and its use again take the person's presence key once: they change the network's policy,
// which the work of every agent follows. Keeping it takes none. Everything here is synthetic.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An owner's page: the writer with somebody to ask, and api's own record of the one provider.
type testComputeOverrunBrowser struct {
	world   *testNetworkDisclosureReview
	catalog *testComputeOverrunCatalog
	saver   *testHarnessSaver
	client  *ComputeClient
	// what api says of the provider, and the answers it took
	state    string
	revision int64
	answers  int
}

func newTestComputeOverrunBrowser(t *testing.T) *testComputeOverrunBrowser {
	t.Helper()
	key := newTestPresenceKey(t, "a provider's answers", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	self := &testComputeOverrunBrowser{saver: &testHarnessSaver{t: t, key: key}, state: "paused", revision: 4}
	self.world, self.catalog = newTestComputeOverrunWriter(t, key)
	self.saver.on(self.world.core)
	self.world.core.sidecarApi = newTestSidecarApi(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		"GET /compute/overruns": func(*http.Request, []byte) (int, string) {
			return 200, fmt.Sprintf(`{"can_answer":true,"providers":[{"provider":"engy","state":%q,"open":%t,"revision":%d}],"overruns":[]}`,
				self.state, self.state == "paused", self.revision)
		},
		"POST /compute/overruns": func(*http.Request, []byte) (int, string) {
			self.answers++
			self.revision++
			return 200, fmt.Sprintf(`{"revision":%d}`, self.revision)
		},
	}))
	self.client = newTestComputeClient(t, self.world.core, nil)
	return self
}

// The person's answer to what the page shows now.
func (self *testComputeOverrunBrowser) answer(t *testing.T, answer string) error {
	t.Helper()
	view, err := self.client.Overruns(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	decision := ComputeProviderDecision{Provider: "engy", Answer: answer, Revision: view.Providers[0].Revision}
	if answer == "stop" {
		if !view.Providers[0].StopPreview.Complete("engy") {
			t.Fatal("the page couldn't tell what a stop does")
		}
		decision.PolicyRevision = view.Providers[0].StopPreview.PolicyRevision
	}
	return self.client.AnswerOverrun(t.Context(), decision, SidecarActConfirmed)
}

// The providers that the network's verified policy stops.
func (self *testComputeOverrunBrowser) stopped(t *testing.T) []string {
	t.Helper()
	acl, err := self.world.ref.client.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	return acl.Rows().GetComputeRows().GetDirectStopped()
}

func TestComputeOverrunStopTakesPresenceInABrowser(t *testing.T) {
	refused := errors.New("the person closed the window")
	for name, current := range map[string]struct {
		change func(browser *testComputeOverrunBrowser)
		asked  int
		want   error
	}{
		"confirmed": {asked: 1},
		"an app's": {change: func(browser *testComputeOverrunBrowser) {
			browser.world.core.SetHarnessSavePresence(nil)
		}},
		"refused": {asked: 1, want: ErrSidecarActPresence, change: func(browser *testComputeOverrunBrowser) {
			browser.saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, refused }
		}},
		"without a key": {want: ErrSidecarActPresence, change: func(browser *testComputeOverrunBrowser) {
			browser.saver.key = nil
		}},
		// while the window is open
		"for routes that moved": {asked: 1, want: ErrComputeProviderChoice, change: func(browser *testComputeOverrunBrowser) {
			browser.saver.open = func(context.Context) { browser.catalog.version++ }
		}},
		"for a policy that moved": {asked: 1, want: ErrComputeProviderChoice, change: func(browser *testComputeOverrunBrowser) {
			browser.saver.open = func(context.Context) { browser.world.ref.tip.Version++ }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			browser := newTestComputeOverrunBrowser(t)
			if current.change != nil {
				current.change(browser)
			}
			err := browser.answer(t, "stop")
			if !errors.Is(err, current.want) || len(browser.saver.asked) != current.asked {
				t.Fatalf("%v, asked %v", err, browser.saver.asked)
			}
			if slices.ContainsFunc(browser.saver.asked, func(save HarnessSave) bool { return save != HarnessSavePolicy }) {
				t.Fatalf("asked %v", browser.saver.asked)
			}
			stops, answers := []string{"engy"}, 1
			if current.want != nil {
				stops, answers = nil, 0
			}
			if !slices.Equal(browser.stopped(t), stops) || browser.answers != answers || current.want != nil && browser.world.ref.prepared != 0 {
				t.Fatalf("the policy stops %v, api heard %d answers, %d pushes prepared", browser.stopped(t), browser.answers, browser.world.ref.prepared)
			}
		})
	}
}

// Used again, the network's calls go to it as before, so it asks as a stop does.
func TestComputeOverrunResumeTakesPresenceInABrowser(t *testing.T) {
	browser := newTestComputeOverrunBrowser(t)
	if err := browser.answer(t, "stop"); err != nil {
		t.Fatal(err)
	}
	browser.state = "stopped"
	browser.saver.asked = nil
	refuse := func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
	browser.saver.answer = refuse
	if err := browser.answer(t, "resume"); !errors.Is(err, ErrSidecarActPresence) || !slices.Equal(browser.stopped(t), []string{"engy"}) {
		t.Fatalf("refused: %v, the policy stops %v", err, browser.stopped(t))
	}
	browser.saver.answer = nil
	if err := browser.answer(t, "resume"); err != nil || len(browser.stopped(t)) != 0 || browser.answers != 2 {
		t.Fatalf("%v, the policy stops %v, api heard %d answers", err, browser.stopped(t), browser.answers)
	}
	if want := []HarnessSave{HarnessSavePolicy, HarnessSavePolicy}; !slices.Equal(browser.saver.asked, want) {
		t.Fatalf("asked %v", browser.saver.asked)
	}
}

// It changes no rule, so nobody is asked, also where nobody could be.
func TestComputeOverrunKeepTakesNoPresence(t *testing.T) {
	browser := newTestComputeOverrunBrowser(t)
	browser.saver.key = nil
	if err := browser.answer(t, "keep"); err != nil || browser.answers != 1 {
		t.Fatalf("%v, api heard %d answers", err, browser.answers)
	}
	if len(browser.saver.asked) != 0 || browser.world.ref.prepared != 0 {
		t.Fatalf("asked %v, %d pushes prepared", browser.saver.asked, browser.world.ref.prepared)
	}
}
