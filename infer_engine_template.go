//go:build !ios_extension && !sidecar_http

// The chat templates that a release gives its local models (DESIGN-COMPUTE §6.5). A model file holds one, as its publisher
// had it that day, and a newer one comes only with a new file of gigabytes, or never. So the manifest may name one that this
// build carries, by its SHA-256, and the engine writes that model's conversations by it. A model without one keeps its file's.
//
//	engine  LiteRT-LM renders the conversation without a message and with it, and reads what the second has more. A template
//	        whose text for the earlier turns changes with a later one is refused there. Google's canonical template for
//	        Gemma 4 moves a turn's text behind the results of its calls, and Qwen's leaves older thoughts out, so neither
//	        can be taken whole. A tool's results come as one message of parts, {name, response}, which neither reads
//	gemma-4 the turns of the file's own template, and of Google's canonical one of 2026-07-09 what a tool declares, null among
//	        arguments, no line between the system text and the tools, and the end of a turn whose last word is a result
//	qwen3.5 LiteRT-LM's own for the model, with the spaces that Qwen's template has, and the empty thought in every answer
//
// The last one renders a message in parts as well, its start before its text (is_appending_to_prefill). A model with a
// running state can't leave out what it has read, so a kept opening of its has to stop right where a first text goes on.
//
// A kept opening and a conversation that goes on are known by the template too (inferEngineHistoryHash), so none is ever
// continued by another.

package sidecar

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"strings"
)

//go:embed infer_engine_template
var inferEngineTemplates embed.FS

// A chat template that this build carries, as the manifest pins it.
type InferManifestTemplate struct {
	// The file's name in infer_engine_template, such as gemma-4.jinja.
	Name string `json:"name"`
	// The lowercase hex SHA-256 of its bytes.
	Sha256 string `json:"sha256"`
}

var inferManifestTemplateNamePattern = &lazyRegexp{expression: `^[a-z0-9][a-z0-9.-]*\.jinja$`}

// Whether it names a template and pins it.
func (self *InferManifestTemplate) valid() bool {
	return len(self.Name) <= 64 && inferManifestTemplateNamePattern.MatchString(self.Name) && inferManifestSha256Pattern().MatchString(self.Sha256)
}

// Whether each of tokens is there once, short and without a space or a line's end.
func inferManifestControlTokensValid(tokens []string) bool {
	seen := map[string]bool{}
	for _, token := range tokens {
		if len(token) < 3 || 64 < len(token) || seen[token] || strings.ContainsFunc(token, func(c rune) bool { return c <= ' ' || '~' < c }) {
			return false
		}
		seen[token] = true
	}
	return len(tokens) <= 256
}

// What the release says of a model's text beyond its file, as each load is given it.
type inferEngineModelText struct {
	// The model's chat template, in place of the one in its file; empty for the file's.
	Template string `json:"template,omitempty"`
	// What is broken in every text that the model is sent (infer_engine_defuse.go).
	ControlTokens []string `json:"control_tokens,omitempty"`
}

// The same of a model that this build's manifest lists.
func inferEngineModelTextOf(local *InferLocalModel) (inferEngineModelText, error) {
	template, err := inferReleaseTemplate(local.template)
	return inferEngineModelText{Template: template, ControlTokens: local.controlTokens}, err
}

// The text of the template that this build carries and template pins; "" for none, which leaves the model file's own.
func inferReleaseTemplate(template *InferManifestTemplate) (string, error) {
	if template == nil {
		return "", nil
	}
	text, err := inferEngineTemplates.ReadFile("infer_engine_template/" + template.Name)
	if err != nil {
		return "", fmt.Errorf("this build carries no chat template %s", template.Name)
	}
	if sum := sha256.Sum256(text); hex.EncodeToString(sum[:]) != template.Sha256 {
		return "", fmt.Errorf("the chat template %s is off its pin", template.Name)
	}
	return string(text), nil
}
