//go:build !ios_extension && !sidecar_http

// Human-only input (§37.14, QD-1946). Parse before asking or dispatching.
// The request schema owns which fields take a value. The service daemon
// owns every header. Text from tools and chat is never interpreted here.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Format limits and delimiters, DESIGN-COMPUTE §37.14.
const (
	humanOpen            = "⟦"
	humanClose           = "⟧"
	humanFirstDescriptor = 3
)

// Refusals carry no input bytes or exception from the secure field.
var (
	ErrHumanInputField       = errors.New("human input: malformed stand-in or unsupported field")
	ErrHumanInputUnavailable = errors.New("human input: use a device with a secure dialog and registered presence key")
	// An ErrHumanInputUnavailable, in its words: here is no secure dialog, or nothing to check the person with
	ErrHumanInputNotHere = fmt.Errorf("%w", ErrHumanInputUnavailable)
	// Two devices saved one name at the same moment, each a value of its own. An ErrHumanInputUnavailable, since nobody
	// but the person can say which of the two stays.
	ErrHumanInputSavedTwice error = &humanInputSavedTwiceError{}
	// The saved values did not read, though asked again for a time: it says nothing of any name.
	errHumanInputUnread   = fmt.Errorf("%w; the saved secrets do not read now", ErrHumanInputUnavailable)
	ErrHumanInputDeclined = errors.New("declined")
	ErrHumanInputRepeated = errors.New("declined twice")
	// The request was answered, ran out or went with its run.
	ErrHumanInputNotWaiting = errors.New("human input: this request no longer waits")
	ErrHumanInputEnclave    = errors.New("a value that you type goes only to a command in your enclave, with ur bash --enclave; start an enclave in Harness › Enclaves")
)

// ErrHumanInputSavedTwice's words, which name neither the value nor its name.
type humanInputSavedTwiceError struct{}

// Says what the person can do about it, and where.
// What the person is told: which of the two stays is theirs to say.
func (*humanInputSavedTwiceError) Error() string {
	return "human input: two saved secrets have this name; erase one of them in Settings › Privacy › Saved secrets or with ur secrets rm"
}

// A caller that asks only whether the value can be had is told, as for any other, that it cannot.
// It is an ErrHumanInputUnavailable to every caller that asks.
func (*humanInputSavedTwiceError) Is(target error) bool { return target == ErrHumanInputUnavailable }

// What a person sees, supplied by the agent. The name of a saved value
// is just a reference and conveys no authority to read it.
type HumanInputField struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Saved bool   `json:"saved,omitempty"`
}

// One occurrence, in bytes of the decoded string.
type humanStandIn struct {
	field HumanInputField
	start int
	end   int
}

// No shell metacharacters, controls or changes of reading direction.
func (self *HumanInputSettings) labelValid(label string) bool {
	if strings.TrimSpace(label) == "" || utf8.RuneCountInString(label) > self.LabelCharacterCount {
		return false
	}
	for _, r := range label {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" .-_", r) {
			return false
		}
	}
	return true
}

// Finds every occurrence or refuses the whole call, including a trailing
// unmatched delimiter. A caller consumes those spans once, in this order.
func humanStandIns(text string) ([]humanStandIn, error) {
	var result []humanStandIn
	for offset := 0; offset < len(text); {
		at := strings.IndexAny(text[offset:], humanOpen+humanClose)
		if at < 0 {
			break
		}
		start := offset + at
		if !strings.HasPrefix(text[start:], humanOpen) {
			return nil, ErrHumanInputField
		}
		first := start + len(humanOpen)
		length := strings.Index(text[first:], humanClose)
		if length < 0 {
			return nil, ErrHumanInputField
		}
		parts := strings.Split(text[first:first+length], ":")
		field := HumanInputField{}
		switch {
		case len(parts) == 2 && parts[0] == "secret":
			field.Label = parts[1]
			field.Saved = true
		case len(parts) == 3 && parts[0] == "ask":
			switch parts[1] {
			case "password", "token", "code", "text":
				field.Kind, field.Label = parts[1], parts[2]
			default:
				return nil, ErrHumanInputField
			}
		default:
			return nil, ErrHumanInputField
		}
		if !DefaultHumanInputSettings().labelValid(field.Label) {
			return nil, ErrHumanInputField
		}
		offset = first + length + len(humanClose)
		result = append(result, humanStandIn{field: field, start: start, end: offset})
	}
	return result, nil
}

// Shared by Harness and MCP before any outward action. Inspect JSON
// strings after decoding escapes. Reject duplicate keys in a request
// containing a stand-in so the card cannot disagree with the executor.
func CheckHumanInput(tool string, arguments []byte) error {
	if !bytes.ContainsAny(arguments, humanOpen+humanClose) && !bytes.Contains(arguments, []byte(`\u27`)) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	decoder.UseNumber()
	var walk func(depth int, allowed bool) error
	walk = func(depth int, allowed bool) error {
		token, err := decoder.Token()
		if err != nil {
			return ErrHumanInputField
		}
		switch value := token.(type) {
		case string:
			fields, err := humanStandIns(value)
			if err != nil || len(fields) > 0 && !allowed {
				return ErrHumanInputField
			}
		case json.Delim:
			switch value {
			case '{':
				keys := map[string]bool{}
				for decoder.More() {
					token, err := decoder.Token()
					key, ok := token.(string)
					if err != nil || !ok || keys[key] || strings.ContainsAny(key, humanOpen+humanClose) {
						return ErrHumanInputField
					}
					keys[key] = true
					fieldAllowed := allowed
					if depth == 0 {
						switch tool {
						case "bash", "enclave_exec", "ssh_exec":
							fieldAllowed = key == "command"
						case "service_call":
							fieldAllowed = key == "body"
						}
					}
					if err := walk(depth+1, fieldAllowed); err != nil {
						return err
					}
				}
			case '[':
				for decoder.More() {
					if err := walk(depth+1, allowed); err != nil {
						return err
					}
				}
			default:
				return ErrHumanInputField
			}
			if _, err := decoder.Token(); err != nil {
				return ErrHumanInputField
			}
		}
		return nil
	}
	if err := walk(0, false); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrHumanInputField
	}
	return nil
}
