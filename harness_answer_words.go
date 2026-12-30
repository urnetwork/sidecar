//go:build !ios_extension && !sidecar_http

// Words that the answers of many tools share (DESIGN-COMPUTE §31.5): a refusal of a call's arguments names the member
// that is wrong and what it takes, never the value it had, and a name that isn't there is answered with the ones that are
// near it.
package sidecar

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// What a member takes, in the words that every tool uses for it.
const (
	ToolTakesId        = "an id as a tool wrote it"
	ToolTakesTime      = "a time with its zone, as 2026-12-29T15:12:00Z"
	ToolTakesUntrusted = "withhold or include"
	ToolTakesActionId  = "an action's id, 64 hexadecimal digits"
)

// A refusal of a tool's arguments that says which one and what it takes. No value of the call is in the text, so an answer
// that may show none can show it. errors.Is finds the tool's own refusal in it, and why a reader of its own refused.
type ToolArgumentError struct {
	text    string
	refusal error
	cause   error
}

// The sentence that answers the call.
func (self *ToolArgumentError) Error() string { return self.text }

// The refusal, and its cause where there is one, so that errors.Is finds either.
func (self *ToolArgumentError) Unwrap() []error {
	if self.cause == nil {
		return []error{self.refusal}
	}
	return []error{self.refusal, self.cause}
}

// refusal said in text's words.
func refusalSaying(refusal error, text string) error {
	return &ToolArgumentError{text: text, refusal: refusal}
}

// err naming the member it is about, with what the reader of an id, a time or a place says itself (IsToolFormError), else
// with what the member takes. One that is neither refusal's nor a reader's, or that names its member, stays as it is.
func refusalNaming(refusal error, err error, member string, takes string) error {
	said := (*ToolArgumentError)(nil)
	switch {
	case IsToolFormError(err):
		return &ToolArgumentError{text: member + ": " + err.Error(), refusal: refusal, cause: err}
	case !errors.Is(err, refusal), errors.As(err, &said):
		return err
	}
	return refusalOfMember(refusal, member, takes)
}

// refusal naming the member it is about.
func refusalOfMember(refusal error, member string, takes string) error {
	return refusalSaying(refusal, member+" takes "+takes)
}

// The words of a refusal of arguments, false for an error that has none of its own.
func ToolArgumentText(err error) (string, bool) {
	if said := (*ToolArgumentError)(nil); errors.As(err, &said) {
		return said.text, true
	}
	return "", false
}

// What a record tool answers to a kind that isn't one: the kinds nearest to it, else those that an agent writes itself.
func RecordKindTakes(given string) string {
	names := []string{}
	for _, kind := range RecordKinds() {
		names = append(names, kind.String())
	}
	if nearest := harnessNearestNames(given, names); 0 < len(nearest) {
		return "kind takes a record kind's name. The nearest: " + harnessPlainNames(nearest)
	}
	return "kind takes a record kind's name, such as claim, handoff, ask, answer, check and note"
}

// The names nearest to given, the nearest first: a misspelling's, or ones that hold it or that it holds. Far ones are left
// out, since a wrong guess costs a call.
func harnessNearestNames(given string, names []string) []string {
	type nearName struct {
		name     string
		distance int
	}
	given = strings.ToLower(given)
	near := []nearName{}
	for _, name := range names {
		lower := strings.ToLower(name)
		distance := harnessCommandDistance(given, lower)
		held := 3 <= min(len(given), len(lower)) && (strings.Contains(lower, given) || strings.Contains(given, lower))
		if given != "" && (held || distance <= max(1, len(given)/4)) {
			near = append(near, nearName{name: name, distance: distance})
		}
	}
	slices.SortStableFunc(near, func(a nearName, b nearName) int {
		return cmp.Or(cmp.Compare(a.distance, b.distance), strings.Compare(a.name, b.name))
	})
	nearest := []string{}
	for _, one := range near {
		nearest = append(nearest, one.name)
	}
	return nearest
}

// The most names that a sentence lists before it counts the rest, and the most bytes of them past the first, so that a
// refusal with its names stays within its bound (HarnessSettings.ToolRefusalByteCount).
const (
	harnessListedNameCount = 8
	harnessListedByteCount = 512
)

// names in a sentence, quoted: `"club", "family" and 3 more`.
func harnessListedNames(names []string) string { return harnessNamesSaid(names, strconv.Quote) }

// names in a sentence as they are: "/evs/club, /evs/family and 3 more".
func harnessPlainNames(names []string) string { return harnessNamesSaid(names, HarnessSanitizeLine) }

// The names as say writes each, cut off with "and N more" past harnessListedNameCount names or harnessListedByteCount
// bytes; the first is always said.
func harnessNamesSaid(names []string, say func(name string) string) string {
	shown, byteCount := []string{}, 0
	for _, name := range names {
		said := say(name)
		if len(shown) == harnessListedNameCount || 0 < len(shown) && harnessListedByteCount < byteCount+len(said) {
			break
		}
		shown = append(shown, said)
		byteCount += len(said)
	}
	if more := len(names) - len(shown); 0 < more {
		shown = append(shown, strconv.Itoa(more)+" more")
	}
	return harnessReadbackNames(shown)
}
