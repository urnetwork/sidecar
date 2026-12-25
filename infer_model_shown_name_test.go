//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The names the apps show, from canonical names, provider ids and names with an effort. A model of no known line keeps
// its own name.
func TestInferModelShownNames(t *testing.T) {
	for name, shown := range map[string]string{
		"":                               "",
		"chutes-qwen3.8-27b-tee-high":    "Qwen3.8 27B",
		"Qwen/Qwen3.5-397B-TEE":          "Qwen3.5 397B",
		"qwen4-35b-a3b-tee":              "Qwen4 35B A3B",
		"qwen4-max":                      "Qwen4 Max",
		"chutes-qwen4-max-high":          "Qwen4 Max",
		"local-gemma-4-e4b-off":          "Gemma 4 E4B",
		"gemma-4-31b":                    "Gemma 4 31B",
		"local-gemma":                    "Gemma",
		"engy-glm-5.2-xhigh":             "GLM-5.2",
		"glm-5.2-max":                    "GLM-5.2",
		"glm-5.3-flash-tee":              "GLM-5.3 Flash",
		"saygm-deepseek-v4.1-flash-1214": "DeepSeek V4.1 Flash 1214",
		"chutes-kimi-k3-tee-high":        "Kimi K3",
		"minimax-m2.5":                   "MiniMax M2.5",
		"chatgpt-gpt-6.2-sol-high":       "GPT-6.2 Sol",
		"gpt-4o-mini":                    "GPT-4o mini",
		"tinfoil-gpt-oss-120b-high":      "gpt-oss-120b",
		"inkling-2-mini-tee":             "Inkling 2 Mini",
		"chutes-amazon-ergo-tee":         "Amazon Ergo",
		"grok-4.7":                       "grok-4.7",
		"grok-grok-4.7-high":             "grok-4.7",
		"google-gemini-4-carbon":         "Gemini 4 Carbon",
		"harness/claude/claude-opus-5-5": "Opus 5.5",
		"claude-haiku-4-5-20251001":      "Haiku 4.5",
		"claude-3-5-sonnet":              "claude-3-5-sonnet",
		"parallel-search":                "parallel-search",
		"local":                          "local",
		"some-house-model-7b-high":       "some-house-model-7b-high",
		"-":                              "-",
		"chutes--":                       "chutes--",
	} {
		if actual := InferModelShownName("", name); actual != shown {
			t.Errorf("%q is shown as %q, not %q", name, actual, shown)
		}
	}
	for _, c := range []struct{ provider, name, shown string }{
		{provider: "saygm", name: "saygm-house-7b-tee-high", shown: "house-7b-tee-high"},
		{provider: "chutes", name: "chutes-qwen4-35b-a3b-tee", shown: "Qwen4 35B A3B"},
		// the price list's rows name the model without its provider
		{provider: "chutes", name: "gemma-4-31b-turbo-tee", shown: "Gemma 4 31B Turbo"},
		{provider: "engy", name: "engy-qwen4-max", shown: "Qwen4 Max"},
	} {
		if actual := InferModelShownName(c.provider, c.name); actual != c.shown {
			t.Errorf("%q of %q is shown as %q, not %q", c.name, c.provider, actual, c.shown)
		}
	}
}

// Every model of the recorded catalogs of the three sellers has a name of its maker's, the same from the seller's id and
// from the canonical name, so a new line in a catalog that nobody gave a name shows here.
func TestInferModelShownNamesOfTheCatalogs(t *testing.T) {
	for _, seller := range []string{"chutes", "engy", "saygm"} {
		data, err := os.ReadFile(filepath.Join("testdata", "infer", "names", seller+".json"))
		if err != nil {
			t.Fatal(err)
		}
		corpus := &testInferNameCorpus{}
		if err := json.Unmarshal(data, corpus); err != nil || len(corpus.Ids) == 0 {
			t.Fatalf("%s: %d ids, %v", seller, len(corpus.Ids), err)
		}
		for _, id := range corpus.Ids {
			shown := InferModelShownName(corpus.Provider, id.Model)
			if shown == id.Model && shown != "gpt-oss-20b" {
				t.Errorf("%s: %q has no shown name", corpus.Provider, id.Model)
			}
			if ofId := InferModelShownName("", id.Id); ofId != shown {
				t.Errorf("%s: %q is shown as %q and %q as %q", corpus.Provider, id.Id, ofId, id.Model, shown)
			}
		}
	}
}
