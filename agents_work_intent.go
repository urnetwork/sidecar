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

// The kinds of an also entry in the intent note format. Its bounds are
// AgentWorkSettings' Intent fields.
const (
	agentWorkIntentDo    = "do"
	agentWorkIntentOffer = "offer"
)

// An agent's account of the request. It belongs to the private run, beside
// the ordinary progress plan, and conveys no authority from the person.
type agentWorkIntent struct {
	Asks    []AgentWorkAsk           `json:"asks,omitempty"`
	Ask     string                   `json:"ask,omitempty"`
	Done    string                   `json:"done,omitempty"`
	Also    []agentWorkIntentAlso    `json:"also,omitempty"`
	Unclear []agentWorkIntentUnclear `json:"unclear,omitempty"`
}

// A request in the person's words. Answered names where the agent says it responded.
// This mark is a claim shown with the result and confers no authority to close a thread.
type AgentWorkAsk struct {
	Text     string `json:"text"`
	Answered string `json:"answered,omitempty"`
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
	copied.Asks = slices.Clone(self.Asks)
	copied.Also = slices.Clone(self.Also)
	copied.Unclear = slices.Clone(self.Unclear)
	return &copied
}

// Raw values distinguish omissions from null and let the decoder bound arrays
// before allocating entries.
type agentWorkIntentArgs struct {
	Asks    jsontext.Value `json:"asks"`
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
	return len(self.Asks) != 0 || len(self.Ask) != 0 || len(self.Done) != 0 || len(self.Also) != 0 || len(self.Unclear) != 0
}

// Reads optional intent without narrowing the legacy Work plan format.
func (self agentWorkIntentArgs) decode(goal string, settings *AgentWorkSettings) (*agentWorkIntent, error) {
	if !self.present() {
		return nil, nil
	}
	if err := checkAgentWorkText(goal, "the goal", settings.IntentGoalCharCount, true); err != nil {
		return nil, err
	}
	ask, err := decodeAgentWorkIntentText(self.Ask, "ask", settings.IntentTextCharCount)
	if err != nil {
		return nil, err
	}
	done, err := decodeAgentWorkIntentText(self.Done, "done", settings.IntentTextCharCount)
	if err != nil {
		return nil, err
	}
	intent := &agentWorkIntent{Ask: ask, Done: done}
	if len(self.Asks) != 0 {
		intent.Asks, err = decodeAgentWorkArray[AgentWorkAsk](self.Asks, settings.IntentAskCount, "asks")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for i, ask := range intent.Asks {
			key := strings.ToLower(strings.Join(strings.Fields(ask.Text), " "))
			if key == "" || seen[key] || utf8.RuneCountInString(ask.Text) > settings.IntentAskCharCount ||
				utf8.RuneCountInString(ask.Answered) > settings.IntentAskCharCount || (ask.Answered != "" && strings.TrimSpace(ask.Answered) == "") {
				return nil, fmt.Errorf("%w: asks entry %d needs a distinct request and an optional answer location, each up to %d characters", ErrAgentToolArguments, i+1, settings.IntentAskCharCount)
			}
			seen[key] = true
		}
	}
	if len(self.Also) != 0 {
		intent.Also, err = decodeAgentWorkArray[agentWorkIntentAlso](self.Also, settings.IntentAlsoCount, "also")
		if err != nil {
			return nil, err
		}
		for i, item := range intent.Also {
			if strings.TrimSpace(item.Text) == "" || settings.IntentItemCharCount < utf8.RuneCountInString(item.Text) ||
				(item.Kind != agentWorkIntentDo && item.Kind != agentWorkIntentOffer) {
				return nil, fmt.Errorf("%w: also entry %d needs text of at most %d characters and a do or offer kind",
					ErrAgentToolArguments, i+1, settings.IntentItemCharCount)
			}
		}
	}
	if len(self.Unclear) != 0 {
		entries, err := decodeAgentWorkArray[agentWorkIntentUnclearArgs](self.Unclear, settings.IntentUnclearCount, "unclear")
		if err != nil {
			return nil, err
		}
		for i, entry := range entries {
			item, err := entry.decode(settings.IntentItemCharCount)
			if err != nil {
				return nil, fmt.Errorf("unclear entry %d: %w", i+1, err)
			}
			intent.Unclear = append(intent.Unclear, item)
		}
	}
	if len(intent.Asks) == 0 && intent.Ask == "" && intent.Done == "" && len(intent.Also) == 0 && len(intent.Unclear) == 0 {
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

// Requires one disposition per issue and bounds the whole item to maxCharCount.
func (self agentWorkIntentUnclearArgs) decode(maxCharCount int) (agentWorkIntentUnclear, error) {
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
	value, err := decodeAgentWorkIntentText(raw, field, maxCharCount)
	if err != nil {
		return agentWorkIntentUnclear{}, err
	}
	if strings.TrimSpace(value) == "" || maxCharCount < utf8.RuneCountInString(self.Text)+utf8.RuneCountInString(value) {
		return agentWorkIntentUnclear{}, fmt.Errorf("%w: the issue and its nonempty %s must total at most %d characters",
			ErrAgentToolArguments, field, maxCharCount)
	}
	*answer = value
	return item, nil
}

// The optional model-facing members, with the same item limits as the decoder.
func agentWorkIntentSchema(settings *AgentWorkSettings) string {
	return fmt.Sprintf(`"ask":{"type":"string","maxLength":%[1]d,"description":"The person's request in their words."},`+
		`"asks":{"type":"array","maxItems":%[7]d,"description":"Each request in the person's words. In your last plan give where you answered it, or file the request with thread_file.","items":{"type":"object","properties":{`+
		`"text":{"type":"string","maxLength":%[8]d},"answered":{"type":"string","maxLength":%[8]d}},"required":["text"],"additionalProperties":false}},`+
		`"done":{"type":"string","maxLength":%[1]d,"description":"What the result must be and how to check it."},`+
		`"also":{"type":"array","maxItems":%[2]d,"items":{"type":"object","properties":{`+
		`"text":{"type":"string","maxLength":%[3]d},"kind":{"type":"string","enum":[%[5]q,%[6]q]}},`+
		`"required":["text","kind"],"additionalProperties":false}},`+
		`"unclear":{"type":"array","maxItems":%[4]d,"description":"Give an issue and exactly one default or question, totaling at most %[3]d characters.",`+
		`"items":{"type":"object","properties":{"text":{"type":"string","maxLength":%[3]d},`+
		`"default":{"type":"string","maxLength":%[3]d},"question":{"type":"string","maxLength":%[3]d}},`+
		`"required":["text"],"additionalProperties":false}}`,
		settings.IntentTextCharCount, settings.IntentAlsoCount, settings.IntentItemCharCount, settings.IntentUnclearCount,
		agentWorkIntentDo, agentWorkIntentOffer, settings.IntentAskCount, settings.IntentAskCharCount)
}
