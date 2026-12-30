//go:build !ios_extension && !sidecar_http

// Ask about a choice, or close an earlier question the agent has settled.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// HarnessToolAskPerson asks the person to settle a choice about their goal.
const HarnessToolAskPerson = "ask_person"

const harnessAskPersonSchema = `{
  "type": "object", "additionalProperties": false,
  "properties": {
    "withdraw": {"type": "string", "description": "The id of a pending question, instead of questions."},
    "why": {"type": "string", "minLength": 1, "maxLength": 300, "description": "With withdraw alone."},
    "questions": {"type": "array", "minItems": 1, "maxItems": 4, "items": {
      "type": "object", "additionalProperties": false, "required": ["question", "header", "options"],
      "properties": {
        "question": {"type": "string", "minLength": 1, "maxLength": 300},
        "header": {"type": "string", "minLength": 1, "description": "A title of a word or two."},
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

const harnessAskPersonDescription = "The person's time is worth far more than any command, so search their files and read first. " +
	"Ask only when blocked on a choice that belongs to the person, " +
	"changes what happens next, and cannot be answered by their files, the repository, the record, or the person's instructions. " +
	"Ask about their desired outcome before taking any action the answer would change. Never ask if a plan is ready. " +
	"Put the recommended choice first. The Harness adds a free-text Other choice. Question and choice indices start at zero. " +
	"Otherwise, take a sensible default and name it. If nobody answers, nothing is decided: your recommendation is not a yes. " +
	"Do everything else that they asked, also a part of the same request that can be done as things are now. " +
	"If you settle it yourself, withdraw the question with withdraw and why. " +
	"An answer grants no approval or disclosure authority."

// Registers the built-in question tool for both profiles: an enclave relays the question to its person (§7.4, §7.10).
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolAskPerson,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			return &harnessAskPersonTool{harness: harness}, nil
		},
	})
}

// A tool that settles choices through the Harness's question broker.
type harnessAskPersonTool struct {
	harness *Harness
}

// Returns the tool name as it appears to the model.
func (*harnessAskPersonTool) Name() string { return HarnessToolAskPerson }

// Describes when to ask and the limits of a response.
func (*harnessAskPersonTool) Description() string { return harnessAskPersonDescription }

// Returns the argument schema for the model.
func (*harnessAskPersonTool) Schema() []byte { return []byte(harnessAskPersonSchema) }

// Runs the call in sequence with the other tools in its batch.
func (*harnessAskPersonTool) Mode() string { return HarnessToolSequential }

// Requests a choice without writing to a tool's target or taking an outward action.
func (*harnessAskPersonTool) Tier() string { return HarnessToolTierRead }

// Binds the call to its verified prompt and returns the resolution from the broker.
func (self *harnessAskPersonTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil || call.ToolName() != HarnessToolAskPerson || call.ToolCallId() != callId {
		return nil, ErrHarnessRunInvalid
	}
	turn, ok := ctx.Value(harnessQuestionTurnKey{}).(harnessQuestionTurn)
	if !ok || turn.id == "" || turn.prompt.Entry.Key == "" {
		return nil, ErrHarnessRunInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) != nil {
		return nil, harnessNotAsked(fmt.Errorf("%w: %s", ErrHarnessQuestionInvalid, harnessToolNotOneObject))
	}
	if fields["withdraw"] == nil && fields["why"] != nil {
		// beside questions it was left out as the call was read (harnessAskPersonForms), so here there is nothing to ask
		return nil, harnessNotAsked(fmt.Errorf(`%w: "why" goes with "withdraw", the id of a pending question. To ask, give "questions"`, ErrHarnessQuestionInvalid))
	}
	if fields["withdraw"] != nil {
		var withdraw struct {
			Id  Id     `json:"withdraw"`
			Why string `json:"why"`
		}
		switch {
		case fields["questions"] != nil:
			return nil, harnessNotAsked(fmt.Errorf(`%w: "withdraw" and "questions" are two calls. Ask in one and withdraw in another`, ErrHarnessQuestionInvalid))
		case json.Unmarshal(args, &withdraw) != nil || withdraw.Id == (Id{}):
			return nil, fmt.Errorf(`%w: "withdraw" is the id of a pending question, as ask_person answered it`, ErrHarnessQuestionInvalid)
		case strings.TrimSpace(withdraw.Why) == "":
			return nil, fmt.Errorf(`%w: "withdraw" needs "why", what you decided instead`, ErrHarnessQuestionInvalid)
		case len(fields) != 2:
			return nil, fmt.Errorf(`%w: "withdraw" goes with "why" alone`, ErrHarnessQuestionInvalid)
		}
		if issue := harnessQuestionTextIssue("why", withdraw.Why, 300, false); issue != "" {
			return nil, fmt.Errorf("%w%s", ErrHarnessQuestionInvalid, issue)
		}
		return self.harness.questions.withdraw(call, withdraw.Id, withdraw.Why)
	}
	questions, err := decodeHarnessQuestions(args)
	if err != nil {
		return nil, harnessNotAsked(err)
	}
	prompt := harnessQuestionEntryOf(ctx, self.harness.journal, call.Run().Id(), turn.prompt.Entry.Key)
	if !prompt.valid() || turn.prompt.Entry.valid() && turn.prompt.Entry != prompt {
		return nil, ErrHarnessRunInvalid
	}
	turn.prompt.Entry = prompt
	if answer := call.agent.deadlineQuestion(questions); answer != nil {
		return answer, nil
	}
	return self.harness.questions.ask(ctx, call, turn, questions)
}

// Whether a call to ask_person that wasn't taken only takes a question back.
func harnessWithdraws(args []byte) bool {
	value, _ := readHarnessToolSchemaJSON(args)
	object, _ := value.(map[string]any)
	return object["withdraw"] != nil && object["questions"] == nil
}

// err, why a call to ask_person asked nothing, in words that begin with that: a model went on as if its person had read a
// question that was refused, and waited for the answer.
func harnessNotAsked(err error) error {
	why := strings.TrimPrefix(err.Error(), ErrHarnessQuestionInvalid.Error())
	return refusalSaying(err, harnessQuestionNotAsked+": "+strings.TrimPrefix(why, ": "))
}

// Reads a single bounded UTF-8 argument object and checks every question.
func decodeHarnessQuestions(args []byte) ([]HarnessQuestion, error) {
	// The maximum valid text, even if encoded using Unicode escapes, fits here.
	if len(args) > 256*1024 || !utf8.Valid(args) {
		return nil, fmt.Errorf("%w: the call is past 256 KiB or no UTF-8", ErrHarnessQuestionInvalid)
	}
	var request struct {
		Questions []HarnessQuestion `json:"questions"`
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return nil, harnessArgumentsRefused(ErrHarnessQuestionInvalid, err, request)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%w: %s", ErrHarnessQuestionInvalid, harnessToolNotOneObject)
	}
	for i := range request.Questions {
		request.Questions[i].Header = harnessQuestionHeader(request.Questions[i].Header)
	}
	if err := validateHarnessQuestions(request.Questions); err != nil {
		return nil, err
	}
	return request.Questions, nil
}
