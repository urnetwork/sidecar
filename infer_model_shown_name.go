//go:build !ios_extension && !sidecar_http

package sidecar

// A model's name as every screen and the public price list show it, made from its canonical name (infer_name.go):
// "qwen4-35b-a3b-tee" is "Qwen4 35B A3B" (DESIGN-UI T1, T4, T49, T69; DESIGN-COMPUTE §48.12). One rule, so the website
// and the apps never name a model differently.

import (
	"strings"
)

// The model lines by the first word of their names, as their makers write them.
// Whoever adds a model of a new line to the catalog adds its line here,
// with a case in TestInferModelShownNames. Without it nothing is wrong or
// lost: the title is the catalog's own name after the provider, as it is there.
var inferModelLines = map[string]string{
	"amazon": "Amazon", "claude": "Claude", "deepseek": "DeepSeek", "devstral": "Devstral", "gemini": "Gemini", "gemma": "Gemma", "glm": "GLM",
	"gpt": "GPT", "grok": "grok", "inkling": "Inkling", "kimi": "Kimi", "llama": "Llama", "minimax": "MiniMax", "mistral": "Mistral", "nemotron": "Nemotron", "qwen": "Qwen",
}

// Words that no rule about their form gets right.
var inferModelWords = map[string]string{"it": "IT", "vl": "VL", "moe": "MoE"}

// OpenAI's own way with its sizes, "GPT-4o mini"; other lines have a "Mini".
var inferModelGptWords = map[string]string{"mini": "mini", "nano": "nano"}

var (
	inferModelLineVersion = &lazyRegexp{expression: `^([a-z]+)([0-9][0-9.]*)$`}
	inferModelVersion     = &lazyRegexp{expression: `^[0-9][0-9.]*[a-z]?$`}
	// 27b, a3b, e4b, v4.1, k3
	inferModelSize      = &lazyRegexp{expression: `^([0-9][0-9.]*[bmt]|[ae][0-9]+b|[a-z][0-9][0-9.]*)$`}
	inferModelClaudeOne = &lazyRegexp{expression: `^claude-([a-z]+)-([0-9]+)(?:-([0-9]{1,2}))?(?:-[0-9]{8})?$`}
)

// The model's name without its provider, its effort and the enclave it runs in. A model of no known line keeps its
// canonical name, after the provider.
func InferModelShownName(provider string, name string) string {
	model := name
	if provider != "" {
		model = strings.TrimPrefix(model, provider+"-")
	}
	bare, _ := inferModelBase(strings.ToLower(model[strings.LastIndexByte(model, '/')+1:]))
	words := strings.Split(bare, "-")
	line, version := inferModelLine(words[0])
	if provider == "" && 1 < len(words) && (line == "" || words[0] == words[1]) {
		// one word before the line is its provider's, which grok's has the name of
		if line, version = inferModelLine(words[1]); line != "" {
			words = words[1:]
		}
	}
	if line == "" {
		return model
	}
	base, rest := strings.Join(words, "-"), words[1:]
	switch line {
	case "Claude":
		one := inferModelClaudeOne.FindStringSubmatch(base)
		if one == nil {
			return model
		}
		if one[3] != "" {
			one[2] += "." + one[3]
		}
		return inferModelWord(one[1]) + " " + one[2]
	case "grok":
		return base
	case "GPT", "GLM":
		if len(rest) == 0 || !inferModelVersion.MatchString(rest[0]) {
			return base
		}
		line, rest = line+"-"+rest[0], rest[1:]
	}
	shown := []string{line + version}
	for _, word := range rest {
		if size, found := inferModelGptWords[word]; found && strings.HasPrefix(line, "GPT-") {
			word = size
		} else {
			word = inferModelWord(word)
		}
		shown = append(shown, word)
	}
	return strings.Join(shown, " ")
}

// The model line of a word such as "gemma" or "qwen3.8", with the version that
// is written onto it, or "" for none.
func inferModelLine(word string) (string, string) {
	if parts := inferModelLineVersion.FindStringSubmatch(word); parts != nil {
		return inferModelLines[parts[1]], parts[2]
	}
	return inferModelLines[word], ""
}

// A name without the effort it runs at and the enclave it runs in, and that
// effort, "" for none. Qwen4 Max is a model, and no effort of Qwen4.
func inferModelBase(model string) (string, string) {
	for _, effort := range []InferEffort{
		InferEffortOff, InferEffortMinimal, InferEffortLow, InferEffortMedium, InferEffortHigh,
		InferEffortXhigh, InferEffortMax,
	} {
		base, found := strings.CutSuffix(model, "-"+string(effort))
		if !found {
			continue
		}
		line, version := inferModelLine(base[strings.LastIndexByte(base, '-')+1:])
		if effort == InferEffortMax && line == "Qwen" && version != "" {
			break
		}
		return strings.TrimSuffix(base, "-tee"), string(effort)
	}
	return strings.TrimSuffix(model, "-tee"), ""
}

// How one word of a model's name is shown: a known spelling, a size in capitals, else capitalized.
func inferModelWord(word string) string {
	if shown, found := inferModelWords[word]; found {
		return shown
	}
	if inferModelSize.MatchString(word) {
		return strings.ToUpper(word)
	}
	if word == "" || word[0] < 'a' || 'z' < word[0] {
		return word
	}
	return strings.ToUpper(word[:1]) + word[1:]
}
