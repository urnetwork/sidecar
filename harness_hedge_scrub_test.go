//go:build !ios_extension && !sidecar_http && !js

// Synthetic provider scripts exercise the live check on each actual
// attempt and the stream selected as the winner. No fixture value goes
// into a failure message.
package sidecar

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

// Check primary, capacity fallback and hedge dispatch separately. The first
// content token can be the start of a private value in the next delta.
func TestHarnessHedgeLiveCheck(t *testing.T) {
	testHarnessHedgeLiveCheck(t, "direct")
}

// Capacity fallback must check both selected destinations.
func TestHarnessHedgeLiveCheckCapacity(t *testing.T) {
	testHarnessHedgeLiveCheck(t, "capacity")
}

// Check the winning hedge from the start of its response.
func TestHarnessHedgeLiveCheckHedge(t *testing.T) {
	testHarnessHedgeLiveCheck(t, "hedge")
}

// Track the selected provider and the first two tokens in a fresh route.
func testHarnessHedgeLiveCheck(t *testing.T, path string) {
	t.Helper()
	const value = "private-fixture"
	asked := testScrubToken("ghp_", testScrubAlnum, 36, 33)
	prompt := "first " + value + " then " + asked
	list := newTestRedactionList(t, nil, 49)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mode := HarnessHedgeOff
	if path == "hedge" {
		mode = HarnessHedgeAuto
	}
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, mode)
	route.agent.harness.liveCheck = check
	route.request.Messages[0].Parts[0].Text = prompt
	detach := route.agent.harness.ui.AttachPerson(route.agent.run.Id())
	defer detach()
	requests := make(chan *InferCall, 2)
	primary := make(chan struct{})
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		select {
		case requests <- call:
		case <-ctx.Done():
			return ctx.Err()
		}
		// The fake clock fires immediately. Make both admitted requests
		// observable before the winning token cancels the primary.
		if path == "hedge" {
			if call.Name == testAlternatePrimary {
				close(primary)
			} else {
				select {
				case <-primary:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		if call.Name == testAlternatePrimary && path == "capacity" {
			return newInferError(InferErrorCapacity, "rate limited")
		}
		emit(&InferEvent{Kind: InferEventStart})
		if call.Name == testAlternatePrimary && path == "hedge" {
			<-ctx.Done()
			return ctx.Err()
		}
		emit(&InferEvent{Kind: InferEventText, Text: "echo " + value[:6]})
		emit(&InferEvent{Kind: InferEventText, Text: value[6:] + " done"})
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	winner, first, err := route.choose(ctx, nil)
	if err != nil {
		t.Fatal("route did not select an admitted attempt")
	}
	defer winner.cancel()
	if winner.hedge != (path == "hedge") || (winner.selection.Name == testAlternateOther) != (path != "direct") {
		t.Fatal("wrong winning provider")
	}
	var reply strings.Builder
	winner.relay(ctx, route.agent, first, func(event *InferEvent) { reply.WriteString(event.Text) })
	if !strings.HasPrefix(reply.String(), "echo [REDACTED:redact:") || !strings.HasSuffix(reply.String(), " done") || strings.Contains(reply.String(), value) {
		t.Error("first token escaped the output check")
	}
	actual := map[string]string{}
	count := 1
	if path != "direct" {
		count++
	}
	for range count {
		select {
		case call := <-requests:
			request := call.Request.Messages[0].Parts[0].Text
			if !strings.HasPrefix(request, "first [REDACTED:redact:") || strings.Contains(request, value) || !strings.HasSuffix(request, asked) {
				t.Error("dispatch escaped the input check or lost the pending question")
			}
			actual[call.Name] = call.Entry.Provider
		case <-ctx.Done():
			t.Fatal("missing admitted request")
		}
	}
	if route.request.Messages[0].Parts[0].Text != prompt || len(actual) != count {
		t.Fatal("the original request changed or a destination was repeated")
	}
	view, err := list.List()
	if err != nil || len(view.Asks) != 1 {
		t.Fatal("expected one pending question across all attempts")
	}
	for _, entry := range view.Entries {
		if entry.Rule != "github-pat" {
			continue
		}
		for _, sent := range entry.SentTo {
			if sent.Kind != "model" || sent.RunId == nil || *sent.RunId != route.agent.run.Id() ||
				sent.Provider == "" || actual[sent.Model] != sent.Provider || sent.Label != string(ComputeLabelNone) {
				t.Fatal("question attributed to a different destination")
			}
			delete(actual, sent.Model)
		}
	}
	if len(actual) != 0 {
		t.Fatal("a dispatched destination was omitted from the question")
	}
}
