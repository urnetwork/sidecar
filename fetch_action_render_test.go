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
