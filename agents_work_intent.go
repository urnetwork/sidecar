//go:build !ios_extension && !sidecar_http

// The optional intent note on a native work_plan report (DESIGN-COMPUTE §33.6).

package sidecar

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Field bounds and tag values in the intent note format.
const (
	agentWorkIntentFieldCharCount = 300
	agentWorkIntentGoalCharCount  = 120
	agentWorkIntentItemCharCount  = 120
	agentWorkIntentAlsoCount      = 5
	agentWorkIntentUnclearCount   = 3
	agentWorkIntentDo             = "do"
	agentWorkIntentOffer          = "offer"
)

// An agent's account of the request. It belongs to the private run, beside
// the ordinary progress plan, and conveys no authority from the person.
type agentWorkIntent struct {
	Ask     string                   `json:"ask,omitempty"`
	Done    string                   `json:"done,omitempty"`
	Also    []agentWorkIntentAlso    `json:"also,omitempty"`
	Unclear []agentWorkIntentUnclear `json:"unclear,omitempty"`
}

// Follow-through the agent intends to do or offer.
type agentWorkIntentAlso struct {
	Text string `json:"text"`
	Kind string `json:"kind"`
}

// An unsettled issue with the default the agent takes or the question it asks.
type agentWorkIntentUnclear struct {
	Text     string `json:"text"`
	Default  string `json:"default,omitempty"`
	Question string `json:"question,omitempty"`
}

// Takes independently owned lists for the accepted Work revision.
func (self *agentWorkIntent) clone() *agentWorkIntent {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Also = slices.Clone(self.Also)
	copied.Unclear = slices.Clone(self.Unclear)
	return &copied
}

// Raw values distinguish omissions from null and let the decoder bound arrays
// before allocating entries.
type agentWorkIntentArgs struct {
	Ask     jsontext.Value `json:"ask"`
	Done    jsontext.Value `json:"done"`
	Also    jsontext.Value `json:"also"`
	Unclear jsontext.Value `json:"unclear"`
}

// Raw disposition keeps an explicit null from silently becoming an omission.
type agentWorkIntentUnclearArgs struct {
	Text     string         `json:"text"`
	Default  jsontext.Value `json:"default"`
	Question jsontext.Value `json:"question"`
}

// Whether the report supplied any intent member.
func (self agentWorkIntentArgs) present() bool {
	return len(self.Ask) != 0 || len(self.Done) != 0 || len(self.Also) != 0 || len(self.Unclear) != 0
}

// Reads optional intent without narrowing the legacy Work plan format.
func (self agentWorkIntentArgs) decode(goal string) (*agentWorkIntent, error) {
	if !self.present() {
		return nil, nil
	}
	if err := checkAgentWorkText(goal, "the goal", agentWorkIntentGoalCharCount, true); err != nil {
		return nil, err
	}
	ask, err := decodeAgentWorkIntentText(self.Ask, "ask", agentWorkIntentFieldCharCount)
	if err != nil {
		return nil, err
	}
	done, err := decodeAgentWorkIntentText(self.Done, "done", agentWorkIntentFieldCharCount)
	if err != nil {
		return nil, err
	}
	intent := &agentWorkIntent{Ask: ask, Done: done}
	if len(self.Also) != 0 {
		intent.Also, err = decodeAgentWorkArray[agentWorkIntentAlso](self.Also, agentWorkIntentAlsoCount, "also")
		if err != nil {
			return nil, err
		}
		for i, item := range intent.Also {
			if strings.TrimSpace(item.Text) == "" || agentWorkIntentItemCharCount < utf8.RuneCountInString(item.Text) ||
				(item.Kind != agentWorkIntentDo && item.Kind != agentWorkIntentOffer) {
				return nil, fmt.Errorf("%w: also entry %d needs text of at most %d characters and a do or offer kind",
					ErrAgentToolArguments, i+1, agentWorkIntentItemCharCount)
			}
		}
	}
	if len(self.Unclear) != 0 {
		entries, err := decodeAgentWorkArray[agentWorkIntentUnclearArgs](self.Unclear, agentWorkIntentUnclearCount, "unclear")
		if err != nil {
			return nil, err
		}
		for i, entry := range entries {
			item, err := entry.decode()
			if err != nil {
				return nil, fmt.Errorf("unclear entry %d: %w", i+1, err)
			}
			intent.Unclear = append(intent.Unclear, item)
		}
	}
	if intent.Ask == "" && intent.Done == "" && len(intent.Also) == 0 && len(intent.Unclear) == 0 {
		return nil, nil
	}
	return intent, nil
}

// Reads one optional, bounded UTF-8 string and keeps its exact contents.
func decodeAgentWorkIntentText(raw jsontext.Value, field string, maxCharCount int) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var text string
	if raw.Kind() != jsontext.KindString || jsonv2.Unmarshal(raw, &text) != nil || maxCharCount < utf8.RuneCountInString(text) {
		return "", fmt.Errorf("%w: %s must be text of at most %d characters", ErrAgentToolArguments, field, maxCharCount)
	}
	return text, nil
}

// Requires one disposition per issue and bounds the whole item.
func (self agentWorkIntentUnclearArgs) decode() (agentWorkIntentUnclear, error) {
	hasDefault, hasQuestion := len(self.Default) != 0, len(self.Question) != 0
	if hasDefault == hasQuestion || strings.TrimSpace(self.Text) == "" {
		return agentWorkIntentUnclear{}, fmt.Errorf("%w: name an issue and give exactly one default or question", ErrAgentToolArguments)
	}
	item := agentWorkIntentUnclear{Text: self.Text}
	answer, field := &item.Default, "default"
	raw := self.Default
	if hasQuestion {
		answer, field, raw = &item.Question, "question", self.Question
	}
	value, err := decodeAgentWorkIntentText(raw, field, agentWorkIntentItemCharCount)
	if err != nil {
		return agentWorkIntentUnclear{}, err
	}
	if strings.TrimSpace(value) == "" || agentWorkIntentItemCharCount < utf8.RuneCountInString(self.Text)+utf8.RuneCountInString(value) {
		return agentWorkIntentUnclear{}, fmt.Errorf("%w: the issue and its nonempty %s must total at most %d characters",
			ErrAgentToolArguments, field, agentWorkIntentItemCharCount)
	}
	*answer = value
	return item, nil
}

// The optional model-facing members, with the same item limits as the decoder.
func agentWorkIntentSchema() string {
	return fmt.Sprintf(`"ask":{"type":"string","maxLength":%[1]d,"description":"The person's request in their words."},`+
		`"done":{"type":"string","maxLength":%[1]d,"description":"What the result must be and how to check it."},`+
		`"also":{"type":"array","maxItems":%[2]d,"items":{"type":"object","properties":{`+
		`"text":{"type":"string","maxLength":%[3]d},"kind":{"type":"string","enum":[%[5]q,%[6]q]}},`+
		`"required":["text","kind"],"additionalProperties":false}},`+
		`"unclear":{"type":"array","maxItems":%[4]d,"description":"Give an issue and exactly one default or question, totaling at most %[3]d characters.",`+
		`"items":{"type":"object","properties":{"text":{"type":"string","maxLength":%[3]d},`+
		`"default":{"type":"string","maxLength":%[3]d},"question":{"type":"string","maxLength":%[3]d}},`+
		`"required":["text"],"additionalProperties":false}}`,
		agentWorkIntentFieldCharCount, agentWorkIntentAlsoCount, agentWorkIntentItemCharCount, agentWorkIntentUnclearCount,
		agentWorkIntentDo, agentWorkIntentOffer)
}
