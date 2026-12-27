//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Kind 23's card as an approver's device renders it (fetch_action.go, CACL's approval_compute_render.go; FETCH-M13-04):
// the whole URL as the agent composed it, its host in punycode, hidden characters escaped, and that the URL appeared
// in nothing the run may fetch from. Off the js leg, as the renderer's own tests are.

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The card of an action FetchUnlistedUrlAction builds: whole, the host in punycode, the URL as composed and the reason
// it waits; a right-to-left override in the URL escaped, never shown as itself.
func TestFetchUnlistedUrlActionCard(t *testing.T) {
	stored, err := FetchUnlistedUrlAction(testFetchUnlistedUrlArgs())
	if err != nil {
		t.Fatal(err)
	}
	render := testComputeRender(t, stored, nil)
	if !render.Whole() || !strings.Contains(render.Text(), "url.host: xn--bcher-kva.example") ||
		!strings.Contains(render.Meaning, "appeared in nothing the run may fetch from") ||
		!strings.Contains(render.Meaning, "https://Bücher.example/a?b=1") {
		t.Errorf("the card:\n%s\n%s", render.Text(), render.Meaning)
	}
	stored, err = FetchUnlistedUrlAction(testFetchHiddenUrlArgs())
	if err != nil {
		t.Fatal(err)
	}
	render = testComputeRender(t, stored, nil)
	if shown := render.Text() + render.Meaning; strings.Contains(shown, "\u202e") || !strings.Contains(shown, `\u{202E}`) {
		t.Errorf("the hidden character on the card:\n%s\n%s", render.Text(), render.Meaning)
	}
}

// The card of a request that carries a value the person redacted: the value by its kind and where it goes, its marker in
// the URL. A URL whose host is not the kind's service, and an action with no such value, name none.
func TestFetchFilledUrlActionCard(t *testing.T) {
	const marker = "[REDACTED:github-pat:1234abcd]"
	card := func(url string, fills bool) *ApprovalRender {
		t.Helper()
		stored, err := FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: url, TaintReasons: []RunTaintReason{RunTaintUntrustedData},
			Secrets: &testFetchSecrets{}, Fills: fills})
		if err != nil {
			t.Fatal(err)
		}
		return testComputeRender(t, stored, nil)
	}
	service := DefaultScrubSettings().KindServiceHosts["github-pat"][0]
	words := "It sends the github-pat value you redacted to " + service + ", its own service"
	if render := card("https://"+service+"/user?token="+marker, true); !render.Whole() || !strings.Contains(render.Meaning, words) ||
		!strings.Contains(render.Meaning, marker) || strings.Contains(render.Meaning, "appeared in nothing") {
		t.Errorf("the card of a filled request:\n%s", render.Meaning)
	}
	for _, render := range []*ApprovalRender{card("https://example.com/a?token="+marker, true), card("https://"+service+"/user?token="+marker, false)} {
		if strings.Contains(render.Meaning, "value you redacted") || !strings.Contains(render.Meaning, "appeared in nothing the run may fetch from") {
			t.Errorf("the card of a request that carries no value:\n%s", render.Meaning)
		}
	}
}

// The card of the action web_fetch files from a tainted run's before-hook: the host in punycode, the override escaped,
// the reason it waits.
func TestWebFetchKind23Card(t *testing.T) {
	world := newTestWebFetchWorld(t, nil)
	composed := "https://Bücher.example/a\u202eb?d=1"
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	request, err := world.tool.Outward(context.Background(), world.newCall(), []byte(fmt.Sprintf(`{"url":%q}`, composed)))
	if err != nil {
		t.Fatal(err)
	}
	render := testComputeRender(t, request.Action, nil)
	shown := render.Text() + "\n" + render.Meaning
	if !strings.Contains(shown, "xn--bcher-kva.example") || strings.Contains(shown, "\u202e") || !strings.Contains(shown, `\u{202E}`) ||
		!strings.Contains(shown, "appeared in nothing the run may fetch from") {
		t.Errorf("the card:\n%s", shown)
	}
}
