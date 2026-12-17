//go:build !ios_extension && !sidecar_http

package sidecar_test

// The direct halves' usage as their providers stream it (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-1; CACHE-4's
// usage part): engy's and SayGM's halves read Chat Completions' last usage block into all the input with its reads, in
// 128-token steps as OpenAI's models before GPT-5.6 report them, and the writes a provider reports beside them.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One canned stream per half: a text delta, the finish, the usage block, [DONE]; the end's usage is the provider's.
func TestDirectHalvesReadCacheUsage(t *testing.T) {
	for _, test := range []struct {
		usage string
		want  sidecar.InferUsage
	}{
		{usage: `{"prompt_tokens":8200,"completion_tokens":20,"total_tokens":8220,"prompt_tokens_details":{"cached_tokens":8064}}`,
			want: sidecar.InferUsage{InputTokens: 8200, OutputTokens: 20, CachedTokens: 8064}},
		{usage: `{"prompt_tokens":8200,"completion_tokens":20,"total_tokens":8220,"prompt_tokens_details":{"cached_tokens":4096,"cache_write_tokens":4000},` +
			`"completion_tokens_details":{"reasoning_tokens":6}}`,
			want: sidecar.InferUsage{InputTokens: 8200, OutputTokens: 20, CachedTokens: 4096, CacheWriteTokens: 4000, ReasoningTokens: 6}},
	} {
		for name, half := range map[string]sidecar.InferProviderHalf{"engy": testEngyHalf(t), "saygm": testSaygmHalf(t)} {
			stream := strings.Join([]string{
				`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"content":"Hi"}}]}`, ``,
				`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`, ``,
				`data: {"model":"glm-5.2","choices":[],"usage":` + test.usage + `}`, ``,
				`data: [DONE]`, ``,
			}, "\n")
			end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       strings.NewReader(stream),
			}, func(event *sidecar.InferEvent) {})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if end.Usage == nil || *end.Usage != test.want {
				t.Fatalf("%s read %s as %+v", name, test.usage, end.Usage)
			}
		}
	}
}
