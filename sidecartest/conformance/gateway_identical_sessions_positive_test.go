//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package conformance

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Two established sessions repeat the same ordinary call in two rounds. Each
// round must reach the local model twice, and each session keeps its own run.
func TestGatewayIdenticalCallsRetainSeparateSessionRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	target, model := newTestCodexTarget(t)
	sessions := []TranscriptSession{{Id: "fixture-garden-first"}, {Id: "fixture-garden-second"}}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	handles := make([]string, len(sessions))
	runs := make([]sidecar.Id, len(sessions))
	responses := make(map[string]bool)
	rounds := []struct {
		prompt  string
		answers [2]string
	}{
		{"Read the fixture garden label.", [2]string{"The garden label lists a tulip.", "The garden label lists a daisy."}},
		{"Read the fixture garden bench label.", [2]string{"The bench label says cedar.", "The bench label says maple."}},
	}
	for round, sample := range rounds {
		func() {
			body := fmt.Sprintf(`{"model":%q,"store":false,"stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":%q}]}]}`, computetest.ScriptedModelDefaultName, sample.prompt)
			type result struct {
				answer, responseID string
				err                error
			}
			turns := make([]*computetest.ScriptedStall, len(sessions))
			requests := make([]*http.Request, len(sessions))
			results := make([]chan result, len(sessions))
			for i := range sessions {
				turns[i] = computetest.NewScriptedStall(0)
				defer turns[i].Release()
				if err := model.Script(&computetest.ScriptedTurn{
					Match: &computetest.ScriptedMatch{Model: computetest.ScriptedModelDefaultName, UserText: sample.prompt},
					Text:  []string{sample.answers[i]},
					Usage: &sidecar.InferUsage{InputTokens: 13, OutputTokens: 9},
					Stall: turns[i],
				}); err != nil {
					t.Fatal(err)
				}
				token, err := target.Token(ctx, &sessions[i])
				if err != nil {
					t.Fatal(err)
				}
				handle := target.SessionHandle(sessions[i].Id)
				if handle == nil || handle.Key() == "" {
					t.Fatal("the fixture did not give the session a handle")
				}
				if round == 0 {
					handles[i] = handle.Key()
				} else if handles[i] != handle.Key() {
					t.Fatalf("session %d changed handles between ordinary calls", i)
				}
				request, err := http.NewRequest(http.MethodPost, target.BaseUrl()+"/v1/responses", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Accept", "text/event-stream")
				request.Header.Set("Session-Id", sessions[i].Id)
				request.Header.Set("Authorization", "Bearer "+token)
				requests[i], results[i] = request, make(chan result, 1)
			}
			requestCtx, stopRequests := context.WithTimeout(ctx, 20*time.Second)
			var pending sync.WaitGroup
			defer func() {
				stopRequests()
				pending.Wait()
			}()
			for i, request := range requests {
				pending.Add(1)
				go func(request *http.Request, output chan<- result) {
					defer pending.Done()
					answer, responseID, err := readGatewayConcurrentTurn(client, request)
					output <- result{answer, responseID, err}
				}(request.WithContext(requestCtx), results[i])
			}
			for _, turn := range turns {
				select {
				case <-turn.Reached():
				case <-requestCtx.Done():
					t.Fatalf("the identical calls in round %d did not reach the model together: %v", round, requestCtx.Err())
				}
			}
			for _, turn := range turns {
				turn.Release()
			}
			roundRuns := make(map[string]sidecar.Id, len(sessions))
			seenTurns := make(map[int]bool, len(sessions))
			for i, output := range results {
				select {
				case got := <-output:
					if got.err != nil || responses[got.responseID] {
						t.Fatalf("session %d did not receive its own completed response in round %d: %v", i, round, got.err)
					}
					answerIndex := slices.Index(sample.answers[:], got.answer)
					if answerIndex < 0 {
						t.Fatalf("session %d did not receive a scripted answer in round %d", i, round)
					}
					turnIndex := round*len(sessions) + answerIndex
					if seenTurns[turnIndex] {
						t.Fatalf("both session responses came from turn %d", turnIndex)
					}
					seenTurns[turnIndex] = true
					responses[got.responseID] = true
					var run sidecar.Id
					matches := 0
					for _, record := range target.Recorded() {
						if record.Handle == handles[i] && record.ResponseId == got.responseID && record.End != nil &&
							record.End.Outcome == sidecar.GatewayRecordCompleted && record.End.Error == nil {
							matches++
							run = record.RunId
						}
					}
					if matches != 1 || run == (sidecar.Id{}) {
						t.Fatalf("session %d did not retain one completed record in round %d", i, round)
					}
					modelMatches := 0
					for _, call := range model.Calls() {
						if call.Turn != turnIndex {
							continue
						}
						if call.Err != nil || call.Request == nil || call.Request.Binding == nil ||
							call.Request.Binding.Handle != handles[i] || call.Request.RunId == nil || *call.Request.RunId != run {
							t.Fatalf("model turn %d does not match session %d's handle and recorded run", turnIndex, i)
						}
						modelMatches++
					}
					if modelMatches != 1 {
						t.Fatalf("session %d's response does not match one model turn in round %d", i, round)
					}
					roundRuns[handles[i]] = run
				case <-requestCtx.Done():
					t.Fatalf("session %d did not complete in round %d: %v", i, round, requestCtx.Err())
				}
			}
			if len(roundRuns) != len(sessions) {
				t.Fatalf("round %d did not record a run for each distinct handle", round)
			}
			for i, handle := range handles {
				run := roundRuns[handle]
				if run == (sidecar.Id{}) {
					t.Fatalf("session %d did not record a run in round %d", i, round)
				}
				if round == 0 {
					runs[i] = run
				} else if runs[i] != run {
					t.Fatalf("session %d changed runs between ordinary calls", i)
				}
			}
		}()
	}
	if handles[0] == handles[1] || runs[0] == runs[1] || len(model.Calls()) != 4 ||
		model.Remaining() != 0 || len(target.Recorded()) != 4 {
		t.Fatal("the four calls were not separately processed and recorded under two stable session identities")
	}
}
