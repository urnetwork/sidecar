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
	Asks      []AgentWorkAsk           `json:"asks,omitempty"`
	FirstPass []string                 `json:"first_pass,omitempty"`
	Later     []agentWorkLaterItem     `json:"later,omitempty"`
	Deadline  string                   `json:"deadline,omitempty"`
	Estimate  int                      `json:"estimate,omitempty"`
	Ask       string                   `json:"ask,omitempty"`
	Done      string                   `json:"done,omitempty"`
	Also      []agentWorkIntentAlso    `json:"also,omitempty"`
	Unclear   []agentWorkIntentUnclear `json:"unclear,omitempty"`
}

// An optional, ranked improvement. An offer carries no permission to start.
type agentWorkLaterItem struct {
	Text string `json:"text"`
	Why  string `json:"why"`
	Kind string `json:"kind"`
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
	copied.FirstPass = slices.Clone(self.FirstPass)
	copied.Later = slices.Clone(self.Later)
	copied.Asks = slices.Clone(self.Asks)
	copied.Also = slices.Clone(self.Also)
	copied.Unclear = slices.Clone(self.Unclear)
	return &copied
}

// Raw values distinguish omissions from null and let the decoder bound arrays
// before allocating entries.
type agentWorkIntentArgs struct {
	Asks      jsontext.Value `json:"asks"`
	FirstPass jsontext.Value `json:"first_pass"`
	Later     jsontext.Value `json:"later"`
	Deadline  jsontext.Value `json:"deadline"`
	Estimate  jsontext.Value `json:"estimate"`
	Ask       jsontext.Value `json:"ask"`
	Done      jsontext.Value `json:"done"`
	Also      jsontext.Value `json:"also"`
	Unclear   jsontext.Value `json:"unclear"`
}

// Raw disposition keeps an explicit null from silently becoming an omission.
type agentWorkIntentUnclearArgs struct {
	Text     string         `json:"text"`
	Default  jsontext.Value `json:"default"`
	Question jsontext.Value `json:"question"`
}

// Whether the report supplied any intent member.
func (self agentWorkIntentArgs) present() bool {
	return len(self.Asks) != 0 || len(self.FirstPass) != 0 || len(self.Later) != 0 || len(self.Deadline) != 0 || len(self.Estimate) != 0 || len(self.Ask) != 0 || len(self.Done) != 0 || len(self.Also) != 0 || len(self.Unclear) != 0
}

// Reads optional intent without narrowing the legacy Work plan format.
func (self agentWorkIntentArgs) decode(goal string, settings *AgentWorkSettings) (*agentWorkIntent, error) {
	if !self.present() {
		return nil, nil
	}
	if err := checkAgentWorkText(goal, "the goal", settings.IntentGoalCharCount, true); err != nil {
		return nil, err
	}
	ask, err := readAgentWorkIntentText(self.Ask, "ask")
	if err != nil {
		return nil, err
	}
	done, err := readAgentWorkIntentText(self.Done, "done")
	if err != nil {
		return nil, err
	}
	intent := &agentWorkIntent{Ask: harnessCut(ask, settings.IntentTextCharCount), Done: harnessCut(done, settings.IntentTextCharCount)}
	if len(self.FirstPass) != 0 {
		intent.FirstPass, err = decodeAgentWorkArray[string](self.FirstPass, settings.FirstPassCount, "first_pass")
		if err != nil {
			return nil, err
		}
		for i, item := range intent.FirstPass {
			item = fitAgentWorkText(item, settings.IntentItemCharCount)
			intent.FirstPass[i] = item
			if err := checkAgentWorkText(item, "a first-pass item", settings.IntentItemCharCount, true); err != nil {
				return nil, err
			}
		}
	}
	if len(self.Later) != 0 {
		intent.Later, err = decodeAgentWorkArray[agentWorkLaterItem](self.Later, settings.LaterCount, "later")
		if err != nil {
			return nil, err
		}
		for i, item := range intent.Later {
			if strings.TrimSpace(item.Text) == "" || strings.TrimSpace(item.Why) == "" ||
				item.Kind != agentWorkIntentDo && item.Kind != agentWorkIntentOffer {
				return nil, fmt.Errorf("%w: later item %d needs text, why and a do or offer kind", ErrAgentToolArguments, i+1)
			}
			intent.Later[i].Text, intent.Later[i].Why = fitAgentWorkPair(item.Text, item.Why, settings.IntentItemCharCount)
		}
	}
	intent.Deadline, err = decodeAgentWorkIntentText(self.Deadline, "deadline", settings.IntentItemCharCount)
	if err != nil {
		return nil, err
	}
	if len(self.Estimate) != 0 && (jsonv2.Unmarshal(self.Estimate, &intent.Estimate) != nil || intent.Estimate <= 0) {
		return nil, fmt.Errorf("%w: estimate must be positive whole minutes", ErrAgentToolArguments)
	}
	if len(self.Asks) != 0 {
		intent.Asks, err = decodeAgentWorkArray[AgentWorkAsk](self.Asks, settings.IntentAskCount, "asks")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for i, ask := range intent.Asks {
			ask.Text = harnessCut(ask.Text, settings.IntentAskCharCount)
			ask.Answered = harnessCut(ask.Answered, settings.IntentAskCharCount)
			intent.Asks[i] = ask
			key := strings.ToLower(strings.Join(strings.Fields(ask.Text), " "))
			if key == "" || seen[key] || (ask.Answered != "" && strings.TrimSpace(ask.Answered) == "") {
				return nil, fmt.Errorf("%w: asks entry %d needs a distinct request and an optional answer location", ErrAgentToolArguments, i+1)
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
			if strings.TrimSpace(item.Text) == "" || (item.Kind != agentWorkIntentDo && item.Kind != agentWorkIntentOffer) {
				return nil, fmt.Errorf("%w: also entry %d needs text and a do or offer kind", ErrAgentToolArguments, i+1)
			}
			intent.Also[i].Text = harnessCut(item.Text, settings.IntentItemCharCount)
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
	if len(intent.Asks) == 0 && len(intent.FirstPass) == 0 && len(intent.Later) == 0 && intent.Deadline == "" && intent.Estimate == 0 && intent.Ask == "" && intent.Done == "" && len(intent.Also) == 0 && len(intent.Unclear) == 0 {
		return nil, nil
	}
	return intent, nil
}

// Reads one optional UTF-8 string and keeps its exact contents.
func readAgentWorkIntentText(raw jsontext.Value, field string) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var text string
	if raw.Kind() != jsontext.KindString || jsonv2.Unmarshal(raw, &text) != nil {
		return "", fmt.Errorf("%w: %s must be text", ErrAgentToolArguments, field)
	}
	return text, nil
}

// Reads one that must also fit in maxCharCount whole: a time, or a question the person answers.
func decodeAgentWorkIntentText(raw jsontext.Value, field string, maxCharCount int) (string, error) {
	text, err := readAgentWorkIntentText(raw, field)
	if err != nil {
		return "", err
	}
	if maxCharCount < utf8.RuneCountInString(text) {
		return "", fmt.Errorf("%w: %s must be text of at most %d characters", ErrAgentToolArguments, field, maxCharCount)
	}
	return text, nil
}

// Two texts that share the room of maxCharCount: the second gets up to half of it, or what the first leaves.
func fitAgentWorkPair(first string, second string, maxCharCount int) (string, string) {
	second = harnessCut(second, max(maxCharCount/2, maxCharCount-utf8.RuneCountInString(first)))
	return harnessCut(first, maxCharCount-utf8.RuneCountInString(second)), second
}

// Requires one disposition per issue, and fits the item in maxCharCount. A question is the person's to answer, so it is
// never cut.
func (self agentWorkIntentUnclearArgs) decode(maxCharCount int) (agentWorkIntentUnclear, error) {
	hasDefault, hasQuestion := len(self.Default) != 0, len(self.Question) != 0
	if hasDefault == hasQuestion || strings.TrimSpace(self.Text) == "" {
		return agentWorkIntentUnclear{}, fmt.Errorf("%w: name an issue and give exactly one default or question", ErrAgentToolArguments)
	}
	if hasQuestion {
		question, err := decodeAgentWorkIntentText(self.Question, "question", maxCharCount-1)
		if err != nil {
			return agentWorkIntentUnclear{}, err
		}
		if strings.TrimSpace(question) == "" {
			return agentWorkIntentUnclear{}, fmt.Errorf("%w: a question needs text", ErrAgentToolArguments)
		}
		return agentWorkIntentUnclear{Text: harnessCut(self.Text, maxCharCount-utf8.RuneCountInString(question)), Question: question}, nil
	}
	taken, err := readAgentWorkIntentText(self.Default, "default")
	if err != nil {
		return agentWorkIntentUnclear{}, err
	}
	if strings.TrimSpace(taken) == "" {
		return agentWorkIntentUnclear{}, fmt.Errorf("%w: a default needs text", ErrAgentToolArguments)
	}
	text, taken := fitAgentWorkPair(self.Text, taken, maxCharCount)
	return agentWorkIntentUnclear{Text: text, Default: taken}, nil
}

// The optional model-facing members. A bound that the decoder fits a text to is not a rule here, where it would refuse
// the call (CO-249).
func agentWorkIntentSchema(settings *AgentWorkSettings) string {
	return fmt.Sprintf(`"ask":{"type":"string","description":"The person's request in their words."},`+
		`"asks":{"type":"array","maxItems":%[6]d,"description":"Each request in the person's words. In your last plan give where you answered it, or file the request with thread_file.","items":{"type":"object","properties":{`+
		`"text":{"type":"string"},"answered":{"type":"string"}},"required":["text"],"additionalProperties":false}},`+
		`"done":{"type":"string","description":"What the result must be and how to check it."},`+
		`"first_pass":{"type":"array","maxItems":%[7]d,"items":{"type":"string"}},`+
		`"estimate":{"type":"integer","minimum":1,"description":"The first pass in minutes."},`+
		`"deadline":{"type":"string","maxLength":%[2]d,"description":"The agreed time, or propose from the first-pass estimate."},`+
		`"later":{"type":"array","maxItems":%[8]d,"items":{"type":"object","properties":{`+
		`"text":{"type":"string"},"why":{"type":"string"},`+
		`"kind":{"type":"string","enum":[%[4]q,%[5]q]}},"required":["text","why","kind"],"additionalProperties":false}},`+
		`"also":{"type":"array","maxItems":%[1]d,"items":{"type":"object","properties":{`+
		`"text":{"type":"string"},"kind":{"type":"string","enum":[%[4]q,%[5]q]}},`+
		`"required":["text","kind"],"additionalProperties":false}},`+
		`"unclear":{"type":"array","maxItems":%[3]d,"description":"Give an issue and exactly one default or question.",`+
		`"items":{"type":"object","properties":{"text":{"type":"string"},`+
		`"default":{"type":"string"},"question":{"type":"string","maxLength":%[9]d}},`+
		`"required":["text"],"additionalProperties":false}}`,
		settings.IntentAlsoCount, settings.IntentItemCharCount, settings.IntentUnclearCount,
		agentWorkIntentDo, agentWorkIntentOffer, settings.IntentAskCount, settings.FirstPassCount, settings.LaterCount, settings.IntentItemCharCount-1)
}
