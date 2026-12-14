//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package conformance

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The conformance target uses its ordinary session API and a harmless local model.
// The two requests must overlap, receive their own answers, and keep distinct runs.
func TestGatewayBoundSessionsKeepConcurrentLocalRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	laptop := newTestConformanceSidecar(t)
	cases := []struct{ session, prompt, answer string }{
		{"fixture-garden", "Name the flower in the fixture garden.", "The fixture garden contains a tulip."},
		{"fixture-kitchen", "Name the fruit in the fixture kitchen.", "The fixture kitchen contains a pear."},
	}
	turns := make([]*computetest.ScriptedTurn, len(cases))
	for i, sample := range cases {
		stall := computetest.NewScriptedStall(0)
		defer stall.Release()
		turns[i] = &computetest.ScriptedTurn{
			Match: &computetest.ScriptedMatch{Model: computetest.ScriptedModelDefaultName, UserText: sample.prompt},
			Text:  []string{sample.answer},
			Usage: &sidecar.InferUsage{InputTokens: 13, OutputTokens: 9},
			Stall: stall,
		}
	}
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: turns})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}

	target, err := NewGatewayTarget(ctx, &GatewayTargetArgs{
		Sidecar: laptop.Sidecar(), NetworkId: laptop.NetworkId(), Router: router,
		Harness: HarnessCodex, StateDirectory: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(target.Close)

	type result struct {
		answer, responseID string
		err                error
	}
	results := make([]chan result, len(cases))
	requests := make([]*http.Request, len(cases))
	handles := make([]string, len(cases))
	for i, sample := range cases {
		token, err := target.Token(ctx, &TranscriptSession{Id: sample.session})
		if err != nil {
			t.Fatal(err)
		}
		handle := target.SessionHandle(sample.session)
		if handle == nil || handle.Key() == "" || (i > 0 && handle.Key() == handles[0]) {
			t.Fatal("the target did not give each session its own handle")
		}
		handles[i] = handle.Key()
		body := fmt.Sprintf(`{"model":%q,"store":false,"stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":%q}]}]}`, computetest.ScriptedModelDefaultName, sample.prompt)
		request, err := http.NewRequest(http.MethodPost, target.BaseUrl()+"/v1/responses", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "text/event-stream")
		request.Header.Set("Session-Id", sample.session)
		request.Header.Set("Authorization", "Bearer "+token)
		requests[i] = request
		results[i] = make(chan result, 1)
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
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
	for i, turn := range turns {
		select {
		case <-turn.Stall.Reached():
		case result := <-results[i]:
			t.Fatalf("session %d completed before both model turns were active: %v", i, result.err)
		case <-requestCtx.Done():
			t.Fatalf("both model turns did not become active: %v", requestCtx.Err())
		}
	}
	for _, turn := range turns {
		turn.Stall.Release()
	}
	responseIDs := make([]string, len(cases))
	for i, sample := range cases {
		select {
		case result := <-results[i]:
			if result.err != nil || result.answer != sample.answer || (i > 0 && result.responseID == responseIDs[0]) {
				t.Fatalf("session %d did not receive its own completed turn: %v", i, result.err)
			}
			responseIDs[i] = result.responseID
		case <-requestCtx.Done():
			t.Fatalf("session %d did not complete: %v", i, requestCtx.Err())
		}
	}
	calls := model.Calls()
	if len(calls) != len(cases) || model.Remaining() != 0 {
		t.Fatal("the local model did not consume exactly the two fixture prompts")
	}

	runByHandle := make(map[string]sidecar.Id, len(cases))
	for _, call := range calls {
		if call.Err != nil || call.Request.RunId == nil || call.Request.Binding == nil ||
			call.Turn < 0 || call.Turn >= len(cases) || call.Request.Binding.Handle != handles[call.Turn] {
			t.Fatal("the local model call did not carry a bound run")
		}
		runByHandle[call.Request.Binding.Handle] = *call.Request.RunId
	}
	if len(runByHandle) != len(cases) || runByHandle[handles[0]] == (sidecar.Id{}) ||
		runByHandle[handles[1]] == (sidecar.Id{}) || runByHandle[handles[0]] == runByHandle[handles[1]] {
		t.Fatal("the bound sessions did not retain distinct runs")
	}
	records := target.Recorded()
	if len(records) != len(cases) {
		t.Fatalf("the target recorded %d calls, want %d", len(records), len(cases))
	}
	for i, handle := range handles {
		matches := 0
		for _, record := range records {
			if record.Handle == handle && record.RunId == runByHandle[handle] &&
				record.ResponseId == responseIDs[i] && record.End != nil &&
				record.End.Outcome == sidecar.GatewayRecordCompleted && record.End.Error == nil {
				matches++
			}
		}
		if matches != 1 {
			t.Fatalf("session %d did not retain one completed record for its own response", i)
		}
	}
}

func readGatewayConcurrentTurn(client *http.Client, request *http.Request) (string, string, error) {
	response, err := client.Do(request)
	if err != nil {
		return "", "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("Responses returned HTTP %d", response.StatusCode)
	}
	return readGatewayConcurrentTurnBody(response.Body)
}

func readGatewayConcurrentTurnBody(body io.Reader) (string, string, error) {
	var answer strings.Builder
	var responseID, completedText string
	lines := bufio.NewScanner(body)
	for lines.Scan() {
		data, ok := strings.CutPrefix(lines.Text(), "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var event struct {
			Type     string `json:"type"`
			Delta    string `json:"delta"`
			Response struct {
				ID     string `json:"id"`
				Output []struct {
					Type    string `json:"type"`
					Content []struct {
						Type string `json:"type"`
						Text string `json:"text"`
					} `json:"content"`
				} `json:"output"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			return "", "", fmt.Errorf("decode a local Responses frame: %w", err)
		}
		switch event.Type {
		case "response.output_text.delta":
			answer.WriteString(event.Delta)
		case "response.completed":
			if responseID != "" || len(event.Response.Output) != 1 ||
				event.Response.Output[0].Type != "message" || len(event.Response.Output[0].Content) != 1 ||
				event.Response.Output[0].Content[0].Type != "output_text" {
				return "", "", fmt.Errorf("the local Responses stream did not produce one completed text item")
			}
			responseID = event.Response.ID
			completedText = event.Response.Output[0].Content[0].Text
		}
	}
	if err := lines.Err(); err != nil {
		return "", "", err
	}
	if responseID == "" || completedText != answer.String() {
		return "", "", fmt.Errorf("the local Responses stream did not complete")
	}
	return answer.String(), responseID, nil
}
