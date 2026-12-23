//go:build !ios_extension && !sidecar_http

// The last operation before a result leaves a human-only call. Match
// echoed bytes against run-only fingerprints even in encoded text and in
// JSON strings that contain escapes. A marker is never a fill capability.
package sidecar

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// Uses authoritative windows including those inside text a remote host
// made to look like a marker. No question and no durable copy are created.
func (self *humanValues) mask(text []byte) []byte {
	if self == nil || self.echoes == nil || len(text) == 0 {
		return text
	}
	list := self.echoes
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return []byte("[REDACTED]")
	}
	var spans []scrubSpan
	match := func(data []byte, decoded *scrubDecoded) {
		for _, hit := range list.windowCandidatesWithLock(data) {
			start, end := hit.start, hit.end
			if decoded != nil {
				start, end = decoded.sourceSpan(start, end)
			}
			spans = append(spans, scrubSpan{start: start, end: end, rule: scrubRuleRedact, class: ScrubClassRedact, marker: list.markerWithLock(scrubRuleRedact, hit.value)})
		}
	}
	match(text, nil)
	for _, fragment := range scrubDecodeAll(text, list.decodeSettingsWithLock()) {
		match(fragment.data, fragment)
	}
	if len(spans) == 0 {
		return text
	}
	clean, _ := scrubApply(text, spans)
	return clean
}

// The most output bytes one byte of a value takes in any form §37.5
// decodes, JSON's \u00XX the longest, with room for a second layer.
const humanEchoEncodedByteCount = 8

// The part of a stream cut at a limit that can hold no half value: the
// filter matches whole ones alone, so the cut's end goes, as long as the
// run's longest value can be in any form the filter decodes.
func (self *humanValues) uncut(text []byte) []byte {
	if self == nil || self.echoes == nil {
		return text
	}
	list := self.echoes
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return nil
	}
	longest := 0
	for _, windows := range list.windows {
		for length := range windows {
			longest = max(longest, length)
		}
	}
	return text[:max(0, len(text)-longest*humanEchoEncodedByteCount)]
}

// Traverses a JSON value in canonical key order. Request keys are
// validated and left alone. Response keys may also echo a supplied value.
func humanJson(data []byte, keys bool, visit func(string) (string, error)) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root any
	if !json.Valid(data) || decoder.Decode(&root) != nil {
		return nil, ErrHumanInputField
	}
	var walk func(any) (any, error)
	walk = func(item any) (any, error) {
		switch value := item.(type) {
		case string:
			return visit(value)
		case json.Number, bool, nil:
			if keys {
				// A service can return a code as a JSON number. Only a
				// replaced literal changes type, to a quoted marker.
				literal, err := json.Marshal(value)
				if err != nil {
					return nil, ErrHumanInputField
				}
				masked, err := visit(string(literal))
				if err != nil || masked != string(literal) {
					return masked, err
				}
			}
		case []any:
			for i, part := range value {
				changed, err := walk(part)
				if err != nil {
					return nil, err
				}
				value[i] = changed
			}
		case map[string]any:
			names := make([]string, 0, len(value))
			for name := range value {
				names = append(names, name)
			}
			slices.Sort(names)
			result := make(map[string]any, len(names))
			for _, name := range names {
				changed, err := walk(value[name])
				if err != nil {
					return nil, err
				}
				if keys {
					name, err = visit(name)
					if err != nil {
						return nil, err
					}
				} else if strings.ContainsAny(name, humanOpen+humanClose) {
					return nil, ErrHumanInputField
				}
				if _, exists := result[name]; exists {
					return nil, ErrHumanInputField
				}
				result[name] = changed
			}
			return result, nil
		}
		return item, nil
	}
	result, err := walk(root)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

// Handles JSON escapes before checking the serialized bytes, including
// numbers. Refuse an ambiguous object rather than echo a duplicate key.
func (self *humanValues) maskBody(body []byte) []byte {
	if !json.Valid(body) {
		return self.mask(body)
	}
	clean, err := humanJson(body, true, func(text string) (string, error) { return string(self.mask([]byte(text))), nil })
	if err != nil {
		return []byte(`"[REDACTED]"`)
	}
	masked := self.mask(clean)
	if !json.Valid(masked) {
		return []byte(`"[REDACTED]"`)
	}
	return masked
}
