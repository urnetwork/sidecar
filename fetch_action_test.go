//go:build !ios_extension && !sidecar_http

package sidecar

// Kind 23 (fetch_action.go; FETCH-M13-04): the action's fields as CACL holds them and its card as an approver's device
// renders it, built byte for byte again; the GET once under its key, a refusal before the request left not_done and
// one after it uncertain; the Lookup done from the key's entry and uncertain without one, never fetching.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A credential matcher that finds one token.
type testFetchSecrets struct {
	secret string
}

func (self *testFetchSecrets) Matches(text []byte) bool {
	return self.secret != "" && bytes.Contains(text, []byte(self.secret))
}

// The action carries the whole URL as composed, its host in punycode, the run's taint reasons and field 70 at basis
// taint; it builds byte for byte again; its card shows the whole URL with hidden characters escaped, the host in
// punycode and that the URL appeared in nothing the run may fetch from; field 70 names the secret and hidden_text
// rules where the URL holds them; a URL whose host no approver can show is refused.
func TestFetchUnlistedUrlAction(t *testing.T) {
	args := &FetchUnlistedUrlActionArgs{
		Url:          "https://Bücher.example/a?b=1",
		TaintReasons: []RunTaintReason{RunTaintUntrustedData, RunTaintWebTool},
		Secrets:      &testFetchSecrets{},
	}
	stored, err := FetchUnlistedUrlAction(args)
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionFetchUnlistedUrl || action.GetVersion() != canonicalActionVersionCompute ||
		action.GetUrl() != "https://Bücher.example/a?b=1" || action.GetHost() != "xn--bcher-kva.example" ||
		!slices.Equal(action.GetTaintReasons(), []string{"untrusted_data", "web_tool"}) ||
		action.GetAuto().GetBasis() != approvalComputeAutoBasisTaint || len(action.GetAuto().GetRules()) != 0 {
		t.Fatalf("the action %v", action)
	}
	again, err := FetchUnlistedUrlAction(args)
	if err != nil || !bytes.Equal(again.Bytes, stored.Bytes) {
		t.Errorf("a retry's action differs: %v", err)
	}
	render := testComputeRender(t, stored, nil)
	if !render.Whole() || !strings.Contains(render.Text(), "url.host: xn--bcher-kva.example") ||
		!strings.Contains(render.Meaning, "appeared in nothing the run may fetch from") ||
		!strings.Contains(render.Meaning, "https://Bücher.example/a?b=1") {
		t.Errorf("the card:\n%s\n%s", render.Text(), render.Meaning)
	}

	// hidden characters and a secret in the URL: escaped on the card, and both rules in field 70
	hidden := &FetchUnlistedUrlActionArgs{
		Url:          "https://site.example/a‮b?token=synthetic-credential-7",
		TaintReasons: []RunTaintReason{RunTaintUntrustedData},
		Secrets:      &testFetchSecrets{secret: "synthetic-credential-7"},
	}
	stored, err = FetchUnlistedUrlAction(hidden)
	if err != nil {
		t.Fatal(err)
	}
	rules := stored.Action.GetAuto().GetRules()
	if !slices.Contains(rules, uint32(SafetyRuleSecret)) || !slices.Contains(rules, uint32(SafetyRuleHiddenText)) {
		t.Errorf("field 70's rules %v", rules)
	}
	render = testComputeRender(t, stored, nil)
	if strings.Contains(render.Text()+render.Meaning, "‮") || !strings.Contains(render.Text()+render.Meaning, `\u{202E}`) {
		t.Errorf("the hidden character on the card:\n%s\n%s", render.Text(), render.Meaning)
	}
	// with no matcher the secret rule holds, since the credentials could not be checked
	stored, err = FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: "https://site.example/plain", TaintReasons: []RunTaintReason{RunTaintUntrustedData}})
	if err != nil || !slices.Contains(stored.Action.GetAuto().GetRules(), uint32(SafetyRuleSecret)) {
		t.Errorf("no matcher: %v", err)
	}
	// a tainted run whose reasons do not read names the missing file
	stored, err = FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: "https://site.example/plain", Secrets: &testFetchSecrets{}})
	if err != nil || !slices.Equal(stored.Action.GetTaintReasons(), []string{string(RunTaintFileMissing)}) {
		t.Errorf("no reasons: %v", err)
	}
	for _, refused := range []string{"", "https://a‮b.example/c", "mailto:someone@site.example", "/relative"} {
		if _, err := FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: refused, Secrets: &testFetchSecrets{}}); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%q: %v", refused, err)
		}
	}
}

// The GET runs once under its key: a second run under the key answers the first's reference and fetches nothing; the
// Lookup answers done from the key's entry; where the GET left but its entry was never written (a crash between), the
// Lookup answers uncertain and nothing is sent again; a refusal before the request left is not_done, and one after
// it uncertain.
func TestWebFetchKind23EffectOnce(t *testing.T) {
	entries := newFetchMemoryEffectEntries(DefaultFetchSettings().EffectEntryMaxCount)
	fetches := 0
	page := &FetchedPage{FinalUrl: "https://site.example/a", Status: 200, Bytes: 1234, Text: "the page"}
	effect := &fetchUnlistedUrlEffect{
		fetch: func(ctx context.Context) (*FetchedPage, error) {
			fetches += 1
			return page, nil
		},
		entries: entries,
	}
	key := []byte("synthetic-effect-key")
	effectRef, err := effect.Run(context.Background(), key)
	if err != nil || fetches != 1 {
		t.Fatalf("the GET: %d fetches, %v", fetches, err)
	}
	if got, _ := effect.result(); got != page {
		t.Error("the effect does not hold its page")
	}
	again, err := effect.Run(context.Background(), key)
	if err != nil || fetches != 1 || !bytes.Equal(again, effectRef) {
		t.Errorf("a second run under the key: %d fetches, %v", fetches, err)
	}
	lookup := FetchUnlistedUrlLookup(entries)
	outcome, err := lookup(context.Background(), nil, key)
	if err != nil || outcome.State != ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, effectRef) {
		t.Errorf("the Lookup of a recorded fetch: %+v %v", outcome, err)
	}
	if strings.Contains(string(effectRef), "site.example") || strings.Contains(string(effectRef), "the page") {
		t.Errorf("the reference names the page: %s", effectRef)
	}

	// a crash after the GET and before its entry: the Lookup finds none, uncertain, and nothing is fetched again
	outcome, err = lookup(context.Background(), nil, []byte("a key whose entry was never written"))
	if err != nil || outcome.State != ApprovalOutcomeUncertain || fetches != 1 {
		t.Errorf("no entry: %+v %v, %d fetches", outcome, err, fetches)
	}

	// refused before its request left: not_done; after it: uncertain
	refusedBefore := &fetchUnlistedUrlEffect{
		fetch: func(ctx context.Context) (*FetchedPage, error) {
			return nil, &SidecarEgressError{Code: SidecarEgressCodeAddressRefused, Message: "synthetic"}
		},
		entries: entries,
	}
	if _, err := refusedBefore.Run(context.Background(), []byte("before")); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("refused before the request: %v", err)
	}
	refusedAfter := &fetchUnlistedUrlEffect{
		fetch: func(ctx context.Context) (*FetchedPage, error) {
			return nil, &FetchError{Code: FetchCodeTimeout, Message: "synthetic", Sent: true}
		},
		entries: entries,
	}
	if _, err := refusedAfter.Run(context.Background(), []byte("after")); err == nil || errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("failed after the request left: %v", err)
	}
	if _, found, _ := entries.Find([]byte("after")); found {
		t.Error("a failed fetch was recorded")
	}
}

// The entries keep at most EffectEntryMaxCount keys, the oldest going; an empty key, a standing grant's, is not kept.
func TestFetchEffectEntriesBounds(t *testing.T) {
	entries := newFetchMemoryEffectEntries(2)
	for _, key := range []string{"one", "two", "three"} {
		if err := entries.Record([]byte(key), []byte("ref "+key)); err != nil {
			t.Fatal(err)
		}
	}
	if _, found, _ := entries.Find([]byte("one")); found {
		t.Error("the oldest key stayed")
	}
	if ref, found, _ := entries.Find([]byte("three")); !found || string(ref) != "ref three" {
		t.Error("the newest key went")
	}
	if err := entries.Record(nil, []byte("ref")); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := entries.Find(nil); found {
		t.Error("an empty key was kept")
	}
}
