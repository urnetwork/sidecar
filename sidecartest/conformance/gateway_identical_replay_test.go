//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package conformance

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Both bound sessions send the same body and caller-supplied operation key.
// Losing one HTTP connection rejoins only its own in-flight response. The
// other session may complete first without substituting or recording a replay.
func TestGatewayIdenticalOperationsRejoinOnlyTheirOwnSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	target, model := newTestCodexTarget(t)
	const prompt = "Read the label on the fixture creek map."
	const modelName = computetest.ScriptedModelDefaultName
	const operation = "read-fixture-map"

	type session struct {
		id, token, handle, prefix, suffix string
		input                             uint64
		stall                             *computetest.ScriptedStall
	}
	sessions := [2]session{
		{id: "creek-map-first", prefix: "First map: ", suffix: "orange trail.", input: 31},
		{id: "creek-map-second", prefix: "Second map: ", suffix: "purple trail.", input: 43},
	}
	for index := range sessions {
		s := &sessions[index]
		s.stall = computetest.NewScriptedStall(1)
		defer s.stall.Release()
		if err := model.Script(&computetest.ScriptedTurn{
			Match: &computetest.ScriptedMatch{Model: modelName, UserText: prompt},
			Text:  []string{s.prefix, s.suffix},
			Usage: &sidecar.InferUsage{InputTokens: s.input, OutputTokens: 7},
			Stall: s.stall,
		}); err != nil {
			t.Fatal(err)
		}
		token, err := target.Token(ctx, &TranscriptSession{Id: s.id})
		if err != nil {
			t.Fatal(err)
		}
		handle := target.SessionHandle(s.id)
		if handle == nil || handle.Key() == "" {
			t.Fatal("the private session did not mint a bound grant")
		}
		s.token, s.handle = token, handle.Key()
	}
	first, peer := &sessions[0], &sessions[1]
	if first.handle == peer.handle {
		t.Fatal("the fixture sessions share a handle")
	}

	// Only the session header and its own bearer differ across sessions.
	body := fmt.Sprintf(`{"model":%q,"store":false,"stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":%q}]}]}`, modelName, prompt)
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request := func(requestContext context.Context, s *session) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(requestContext, http.MethodPost, target.BaseUrl()+"/v1/responses", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer "+s.token)
		req.Header.Set("Session-Id", s.id)
		req.Header.Set("Idempotency-Key", operation)
		return req
	}
	waitStall := func(s *session) {
		t.Helper()
		select {
		case <-s.stall.Reached():
		case <-ctx.Done():
			t.Fatalf("the %s call did not reach its scripted barrier: %v", s.id, ctx.Err())
		}
	}

	firstContext, disconnect := context.WithCancel(ctx)
	defer disconnect()
	original := openGatewayReplayPrefix(t, client, request(firstContext, first))
	waitStall(first)
	other := openGatewayReplayPrefix(t, client, request(ctx, peer))
	waitStall(peer)
	if original.delta != first.prefix || other.delta != peer.prefix || original.id == other.id {
		t.Fatal("the two in-flight sessions did not receive their own distinct response prefixes")
	}

	disconnect()
	original.body.Close()
	rejoined := openGatewayReplayPrefix(t, client, request(ctx, first))
	// Neither model has been released. Receiving this delta proves that the
	// retry follows the existing first stream rather than waiting for a new one.
	if rejoined.id != original.id || rejoined.delta != first.prefix {
		t.Fatal("the first session's retry did not rejoin its original active response")
	}
	peer.stall.Release()
	peerText, peerId, err := readGatewayConcurrentTurnBody(other.stream)
	if err != nil || peerId != other.id || peerText != peer.prefix+peer.suffix {
		t.Fatalf("the peer did not complete its own response while the first was held: %v", err)
	}
	first.stall.Release()
	firstText, firstId, err := readGatewayConcurrentTurnBody(rejoined.stream)
	if err != nil || firstId != original.id || firstText != first.prefix+first.suffix {
		t.Fatalf("the rejoined session did not complete its original response: %v", err)
	}
	keptText, keptId, err := readGatewayConcurrentTurn(client, request(ctx, peer))
	if err != nil || keptId != peerId || keptText != peerText {
		t.Fatalf("the peer's kept retry did not return its original completed response: %v", err)
	}

	calls, records := model.Calls(), target.Recorded()
	if len(calls) != 2 || model.Remaining() != 0 || len(records) != 2 {
		t.Fatalf("the model dispatched %d calls and the recorder received %d entries, want two each", len(calls), len(records))
	}
	ids := [2]string{firstId, peerId}
	runs := [2]sidecar.Id{}
	for _, call := range calls {
		if call.Turn < 0 || call.Turn >= len(sessions) || call.Err != nil || call.Request == nil ||
			call.Request.Binding == nil || call.Request.RunId == nil || *call.Request.RunId == (sidecar.Id{}) {
			t.Fatal("a model dispatch did not carry its bound fixture run")
		}
		index := call.Turn
		if call.Request.Binding.Handle != sessions[index].handle || runs[index] != (sidecar.Id{}) {
			t.Fatal("a model dispatch crossed or duplicated a session handle")
		}
		runs[index] = *call.Request.RunId
	}
	if runs[0] == (sidecar.Id{}) || runs[1] == (sidecar.Id{}) || runs[0] == runs[1] {
		t.Fatal("the two model dispatches did not retain separate runs")
	}
	seen := map[string]bool{}
	for _, record := range records {
		index := 0
		if record.ResponseId == ids[1] {
			index = 1
		}
		if seen[record.ResponseId] || record.ResponseId != ids[index] || record.Handle != sessions[index].handle ||
			record.RunId != runs[index] || record.End == nil || record.End.Outcome != sidecar.GatewayRecordCompleted ||
			record.End.Error != nil || record.End.Usage == nil || record.End.Usage.InputTokens != sessions[index].input ||
			record.End.Usage.OutputTokens != 7 {
			t.Fatal("the recorder did not associate one completed usage report with each original run and response")
		}
		seen[record.ResponseId] = true
	}
	if !bytes.Equal(records[0].Body, records[1].Body) {
		t.Fatal("the gateway did not route the same input bytes to both calls")
	}
	t.Log("identical bodies and operation keys produced two distinct bound responses, two local model calls and two recorder completions across the disconnect and retries")
}

type gatewayReplayPrefix struct {
	id, delta string
	body      io.ReadCloser
	stream    io.Reader
}

// Observes the real first Responses delta without consuming the remainder.
// The returned reader replays its prefix so the ordinary completion parser
// still checks every delta and the final item.
func openGatewayReplayPrefix(t *testing.T, client *http.Client, request *http.Request) *gatewayReplayPrefix {
	t.Helper()
	res, err := client.Do(request)
	if err != nil {
		t.Fatalf("open the bound response: %v", err)
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the bound response returned HTTP %d", res.StatusCode)
	}
	reader := bufio.NewReader(res.Body)
	var prefix bytes.Buffer
	var responseId string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("the bound response ended before its first delta: %v", err)
		}
		prefix.WriteString(line)
		data, found := strings.CutPrefix(strings.TrimSpace(line), "data: ")
		if !found {
			continue
		}
		var frame struct {
			Type     string `json:"type"`
			Delta    string `json:"delta"`
			Response struct {
				Id string `json:"id"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(data), &frame); err != nil {
			t.Fatalf("decode the in-flight response frame: %v", err)
		}
		switch frame.Type {
		case "response.created":
			if responseId != "" || frame.Response.Id == "" {
				t.Fatal("the in-flight response did not have a single original ID")
			}
			responseId = frame.Response.Id
		case "response.output_text.delta":
			if responseId == "" || frame.Delta == "" {
				t.Fatal("the in-flight response did not have an ID and text prefix")
			}
			return &gatewayReplayPrefix{id: responseId, delta: frame.Delta, body: res.Body,
				stream: io.MultiReader(bytes.NewReader(prefix.Bytes()), reader)}
		case "response.completed", "response.failed":
			t.Fatalf("the bound response reached %s before its first delta", frame.Type)
		}
	}
}
