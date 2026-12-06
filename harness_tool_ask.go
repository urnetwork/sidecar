//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// HarnessToolAskPerson asks the person to settle a choice about their goal.
const HarnessToolAskPerson = "ask_person"

const harnessAskPersonSchema = `{
  "type": "object", "additionalProperties": false, "required": ["questions"],
  "properties": {
    "questions": {"type": "array", "minItems": 1, "maxItems": 4, "items": {
      "type": "object", "additionalProperties": false, "required": ["question", "header", "options"],
      "properties": {
        "question": {"type": "string", "minLength": 1, "maxLength": 300},
        "header": {"type": "string", "minLength": 1, "maxLength": 12},
        "options": {"type": "array", "minItems": 2, "maxItems": 4, "items": {
          "type": "object", "additionalProperties": false, "required": ["label", "description"],
          "properties": {
            "label": {"type": "string", "minLength": 1, "maxLength": 60},
            "description": {"type": "string", "minLength": 1, "maxLength": 200},
            "preview": {"type": "string", "maxLength": 2048, "description": "Plain text, up to 2 KiB."}
          }
        }},
        "multi_select": {"type": "boolean"},
        "recommended": {"type": ["integer", "null"], "minimum": 0, "maximum": 3,
          "description": "Zero-based index of your recommended option, or omit if none. Put the recommendation first."}
      }
    }}
  }
}`

const harnessAskPersonDescription = "Read first. Ask only when blocked on a choice that belongs to the person, " +
	"changes what happens next, and cannot be answered by the repository, the record, or the person's instructions. " +
	"Ask about their desired outcome before taking any action the answer would change. Never ask if a plan is ready. " +
	"Put the recommended choice first. The Harness adds a free-text Other choice. Question and choice indices start at zero. " +
	"Otherwise, take a sensible default and name it. When a recommendation is taken for an unattended or timed-out question, " +
	"say what was decided in the result. An answer grants no approval or disclosure authority."

func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolAskPerson,
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			return &harnessAskPersonTool{harness: harness}, nil
		},
	})
}

type harnessAskPersonTool struct {
	harness *Harness
}

func (*harnessAskPersonTool) Name() string        { return HarnessToolAskPerson }
func (*harnessAskPersonTool) Description() string { return harnessAskPersonDescription }
func (*harnessAskPersonTool) Schema() []byte      { return []byte(harnessAskPersonSchema) }
func (*harnessAskPersonTool) Mode() string        { return HarnessToolSequential }
func (*harnessAskPersonTool) Tier() string        { return HarnessToolTierRead }

func (self *harnessAskPersonTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil || call.ToolName() != HarnessToolAskPerson || call.ToolCallId() != callId {
		return nil, ErrHarnessRunInvalid
	}
	turn, ok := ctx.Value(harnessQuestionTurnKey{}).(harnessQuestionTurn)
	if !ok || turn.id == "" || turn.prompt.Entry.Key == "" {
		return nil, ErrHarnessRunInvalid
	}
	questions, err := decodeHarnessQuestions(args)
	if err != nil {
		return nil, err
	}
	prompt := harnessQuestionEntryOf(ctx, self.harness.journal, call.Run().Id(), turn.prompt.Entry.Key)
	if !prompt.valid() || turn.prompt.Entry.valid() && turn.prompt.Entry != prompt {
		return nil, ErrHarnessRunInvalid
	}
	turn.prompt.Entry = prompt
	resolution, err := self.harness.questions.ask(ctx, call, turn, questions)
	if err != nil {
		return nil, err
	}
	return resolution.toolResult(), nil
}

func decodeHarnessQuestions(args []byte) ([]HarnessQuestion, error) {
	// The maximum valid text, even if encoded using Unicode escapes, fits here.
	if len(args) > 256*1024 || !utf8.Valid(args) {
		return nil, ErrHarnessQuestionInvalid
	}
	var request struct {
		Questions []HarnessQuestion `json:"questions"`
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return nil, errors.Join(ErrHarnessQuestionInvalid, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, ErrHarnessQuestionInvalid
	}
	if err := validateHarnessQuestions(request.Questions); err != nil {
		return nil, err
	}
	return request.Questions, nil
}
