// Snow's vLLM gateway speaks OpenAI Responses on its restricted network. The opt-in smoke uses the conformance
// client's transport and Codex response checks with one fixed prompt and no harness process or gateway credential.

package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	snowResponsesBaseUrlEnv = "UR_SNOW_RESPONSES_BASE_URL"
	snowResponsesModelEnv   = "UR_SNOW_RESPONSES_MODEL"
)

// Runs one synthetic, stateless Responses turn against the configured model.
func TestSnowResponsesSmoke(t *testing.T) {
	baseUrl, model := os.Getenv(snowResponsesBaseUrlEnv), os.Getenv(snowResponsesModelEnv)
	if baseUrl == "" && model == "" {
		t.Skipf("set %s and %s to run the Snow smoke", snowResponsesBaseUrlEnv, snowResponsesModelEnv)
	}
	if err := runSnowResponses(t.Context(), baseUrl, model); err != nil {
		t.Fatal(err)
	}
}

// Sends a bounded, credential-free request directly to the supplied base URL and checks the synthetic answer.
func runSnowResponses(ctx context.Context, baseUrl, model string) error {
	endpoint, err := url.Parse(strings.TrimSuffix(baseUrl, "/"))
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.EscapedPath() != "/v1" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return fmt.Errorf("set %s to an HTTP or HTTPS base URL ending in /v1, with no credentials, query or fragment", snowResponsesBaseUrlEnv)
	}
	if model == "" || strings.TrimSpace(model) != model {
		return fmt.Errorf("set %s to the deployed model id", snowResponsesModelEnv)
	}
	endpoint.Path += "/responses"
	body, err := json.Marshal(map[string]any{
		"model":             model,
		"input":             "Reply with the single word pong.",
		"max_output_tokens": 128,
		"reasoning":         map[string]string{"effort": "none"},
		"store":             false,
		"stream":            false,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	settings := DefaultRunSettings()
	settings.AnswerByteCount = 64 * 1024
	manifest := &TranscriptManifest{Headers: map[string]string{"Content-Type": "application/json", "Accept": "application/json"}}
	request := &TranscriptRequest{Expect: &TranscriptExpect{Status: http.StatusOK}}
	answer, err := send(ctx, client, settings, endpoint.String(), manifest, &TranscriptSession{}, request, body, "")
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("Responses request: %w", ctx.Err())
		}
		return errors.New("Responses request or response read failed")
	}
	if answer.Status != http.StatusOK {
		return fmt.Errorf("Responses returned HTTP %d", answer.Status)
	}
	mediaType, _, err := mime.ParseMediaType(answer.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || settings.AnswerByteCount <= int64(len(answer.Body)) || !json.Valid(answer.Body) {
		return errors.New("Responses did not return a bounded JSON answer")
	}
	checked := ProfileOf(HarnessCodex).Check(request, body, answer)
	if len(checked.Failures) != 0 {
		return errors.New("Responses answer failed the Codex wire checks")
	}
	response := decodeObject(answer.Body)
	if checked.ResponseId == "" || stringOf(response, "status") != "completed" || stringOf(response, "model") != model {
		return errors.New("Responses did not complete with an id for the requested model")
	}
	var output strings.Builder
	items, _ := response["output"].([]any)
	for _, rawItem := range items {
		item, _ := rawItem.(map[string]any)
		if stringOf(item, "type") != "message" {
			continue
		}
		parts, _ := item["content"].([]any)
		for _, rawPart := range parts {
			part, _ := rawPart.(map[string]any)
			output.WriteString(stringOf(part, "text"))
		}
	}
	text := strings.TrimSpace(output.String())
	if text == "" {
		return errors.New("Responses completed with no generated text")
	}
	if !strings.EqualFold(strings.TrimSuffix(text, "."), "pong") {
		return errors.New("Responses returned an unexpected answer to the synthetic prompt")
	}
	return nil
}

// Holds the request to its fixed body and credential-free headers, and exercises the same checker without Snow.
func TestSnowResponsesContract(t *testing.T) {
	const wantBody = `{"input":"Reply with the single word pong.","max_output_tokens":128,"model":"fixture-model","reasoning":{"effort":"none"},"store":false,"stream":false}`
	const reply = `{"id":"resp_fixture","object":"response","status":"completed","model":"fixture-model","output":[{"id":"msg_fixture","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"pong"}]}],"usage":{"input_tokens":8,"output_tokens":1,"total_tokens":9}}`
	const providerCanary = "synthetic-provider-body-canary"
	for _, testCase := range []struct {
		name, body, failure string
		status              int
	}{
		{name: "complete", body: reply, status: http.StatusOK},
		{name: "normalized answer", body: strings.Replace(reply, `"text":"pong"`, `"text":" Pong.\n"`, 1), status: http.StatusOK},
		{name: "missing usage", body: strings.Replace(reply, `"usage":{`, `"unrecognized":{`, 1), status: http.StatusOK, failure: "Codex wire checks"},
		{name: "invalid response object", body: `{"object":"` + providerCanary + `"}`, status: http.StatusOK, failure: "Codex wire checks"},
		{name: "incomplete", body: strings.Replace(reply, `"status":"completed"`, `"status":"incomplete"`, 1), status: http.StatusOK, failure: "did not complete"},
		{name: "no text", body: strings.Replace(reply, `"text":"pong"`, `"text":""`, 1), status: http.StatusOK, failure: "no generated text"},
		{name: "incorrect answer", body: strings.Replace(reply, `"text":"pong"`, `"text":"`+providerCanary+`"`, 1), status: http.StatusOK, failure: "unexpected answer"},
		{name: "provider error", body: `{"error":{"message":"` + providerCanary + `"}}`, status: http.StatusBadGateway, failure: "HTTP 502"},
		{name: "redirect", status: http.StatusTemporaryRedirect, failure: "HTTP 307"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var requestCount atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requestCount.Add(1)
				if request.Method != http.MethodPost || request.URL.RequestURI() != "/v1/responses" {
					t.Error("the smoke did not send a POST to /v1/responses")
				}
				for name := range request.Header {
					switch name {
					case "Accept", "Accept-Encoding", "Connection", "Content-Length", "Content-Type", "User-Agent":
					default:
						t.Errorf("the smoke sent an unexpected header %s", name)
					}
				}
				body, err := io.ReadAll(request.Body)
				if err != nil || string(body) != wantBody || request.Header.Get("Content-Type") != "application/json" {
					t.Error("the request did not carry exactly the synthetic JSON body")
				}
				writer.Header().Set("Content-Type", "application/json")
				if testCase.status == http.StatusTemporaryRedirect {
					writer.Header().Set("Location", "/unexpected")
				}
				writer.WriteHeader(testCase.status)
				fmt.Fprint(writer, testCase.body)
			}))
			defer server.Close()
			baseUrl := server.URL + "/v1"
			if err := runSnowResponses(t.Context(), strings.Replace(baseUrl, "://", "://synthetic@", 1), "fixture-model"); err == nil {
				t.Fatal("the smoke accepted credentials in the URL")
			}
			err := runSnowResponses(t.Context(), baseUrl, "fixture-model")
			if err != nil && strings.Contains(err.Error(), providerCanary) {
				t.Fatal("the smoke error exposed the provider's response text")
			}
			switch {
			case testCase.failure == "" && err != nil:
				t.Fatal(err)
			case testCase.failure != "" && (err == nil || !strings.Contains(err.Error(), testCase.failure)):
				t.Fatalf("wanted %q, got %v", testCase.failure, err)
			}
			if count := requestCount.Load(); count != 1 {
				t.Fatalf("the smoke sent %d requests, want one", count)
			}
		})
	}
}
