//go:build !ios_extension && !sidecar_http

// The control tokens of a model, broken in every text that is sent to it. A chat template puts each text into the prompt as
// it is. So a mail or a page that holds </tool_response> would end the tool's result for the model, and what stands behind
// it would read as the person's word or as a call of the model's own.
//
// Which these are differs from model to model, so the manifest names each model's (InferManifestModel.ControlTokens): the
// ones of its tokenizer that open, close or fill something in a conversation, and the marks that its calls are written in.
// Forms that no model has as text for anything else are broken for every model.

package sidecar

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Gemma 4's <|turn>, <turn|>, <|tool_response>, <|"|> and <|image|>, Qwen's <|im_start|> and their like, Gemma 3's
// <start_of_turn> and <end_of_turn>, the ends of a text, and the thousand that Nemotron keeps free, such as <SPECIAL_18>.
const inferEngineControlTokenForms = `<\|[A-Za-z_"]+\|?>|<[A-Za-z_]+\|>|<(?:start|end)_of_[a-z]+>|<(?:bos|eos)>|<SPECIAL_[0-9]+>`

// Breaks the control tokens of one model.
type inferEngineDefuser struct {
	pattern *regexp.Regexp
}

// What breaks controlTokens, as a model's manifest names them, and the forms that every model has broken.
func newInferEngineDefuser(controlTokens []string) *inferEngineDefuser {
	alternatives := []string{}
	for _, token := range controlTokens {
		if token != "" {
			alternatives = append(alternatives, regexp.QuoteMeta(token))
		}
	}
	// the longest first, so that one that another begins with is found whole
	slices.SortFunc(alternatives, func(a string, b string) int { return len(b) - len(a) })
	return &inferEngineDefuser{pattern: regexp.MustCompile(strings.Join(append(alternatives, inferEngineControlTokenForms), "|"))}
}

// text with every control token broken by a space after its first character, so the tokenizer reads it as the text it is.
func (self *inferEngineDefuser) text(text string) string {
	return self.pattern.ReplaceAllStringFunc(text, func(token string) string {
		return token[:1] + " " + token[1:]
	})
}

// value, a decoded JSON value, with every key and text in it defused.
func (self *inferEngineDefuser) value(value any) any {
	switch value := value.(type) {
	case string:
		return self.text(value)
	case []any:
		for i, element := range value {
			value[i] = self.value(element)
		}
		return value
	case map[string]any:
		defused := make(map[string]any, len(value))
		for key, element := range value {
			defused[self.text(key)] = self.value(element)
		}
		return defused
	}
	return value
}

// encoded, a JSON value, defused, its numbers as they are written; false where it is no JSON value.
func (self *inferEngineDefuser) json(encoded []byte) (json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, false
	}
	defused, err := json.Marshal(self.value(value))
	return defused, err == nil
}

// A tool call's arguments as a JSON object, as the engine takes them: the text's JSON where it is some, else the text as
// a JSON string.
func (self *inferEngineDefuser) arguments(arguments string) json.RawMessage {
	if defused, ok := self.json([]byte(arguments)); ok {
		return defused
	}
	quoted, _ := json.Marshal(self.text(arguments))
	return quoted
}
