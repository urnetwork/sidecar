//go:build !ios_extension && !sidecar_http

// What a tool's own decoder says of arguments it doesn't take. A call that the declaration already held to meets it seldom,
// and then the refusal names the member and what it takes (DESIGN-COMPUTE §31.5), as the declaration's does
// (harness_tool_schema.go), and never a word of the call.

package sidecar

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Why a decoder didn't take arguments into v, in the names of v's own members and what each takes. The text of the decoder's
// error is never used: it can hold a word of the call. Empty where err tells none of it.
func ToolArgumentsIssue(err error, v any) string {
	var kind *json.UnmarshalTypeError
	if errors.As(err, &kind) && kind.Type != nil {
		takes := "must be " + harnessToolGoKind(kind.Type) + "."
		// a map's own key can stand in the field's path, and is no name of ours
		name := kind.Field[strings.LastIndexByte(kind.Field, '.')+1:]
		if slices.Contains(harnessToolGoMembers(reflect.TypeOf(v), nil), name) {
			return "Member " + strconv.Quote(name) + " " + takes
		}
		return "The arguments " + takes
	}
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return harnessToolNotOneObject
	}
	if err == nil || !strings.HasPrefix(err.Error(), "json: unknown field ") {
		return ""
	}
	members := harnessToolGoMembers(reflect.TypeOf(v), nil)
	if len(members) == 0 {
		return "The tool takes no arguments."
	}
	slices.Sort(members)
	for i, name := range members {
		members[i] = strconv.Quote(name)
	}
	return harnessToolChoicesRefusal("The tool takes only ", slices.Compact(members), 0)
}

// The names that a decoder knows in kind and in what its members hold, by their json tags.
func harnessToolGoMembers(kind reflect.Type, seen []reflect.Type) []string {
	for kind != nil && slices.Contains([]reflect.Kind{reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map}, kind.Kind()) {
		kind = kind.Elem()
	}
	if kind == nil || kind.Kind() != reflect.Struct || slices.Contains(seen, kind) {
		return nil
	}
	seen = append(slices.Clone(seen), kind)
	names := []string{}
	for i := range kind.NumField() {
		field := kind.Field(i)
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if tag == "-" || !field.IsExported() && !field.Anonymous {
			continue
		}
		if tag != "" {
			names = append(names, tag)
		}
		names = append(names, harnessToolGoMembers(field.Type, seen)...)
	}
	return names
}

// What a Go type takes, in a schema's words.
func harnessToolGoKind(kind reflect.Type) string {
	for kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	switch kind.Kind() {
	case reflect.Bool:
		return "true or false"
	case reflect.String:
		return "text"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Slice, reflect.Array:
		return "a list"
	case reflect.Struct, reflect.Map:
		return "an object"
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "a whole number, 0 or more"
	}
	return "a whole number"
}

// refusal with why a decoder didn't take a call's arguments into v (ToolArgumentsIssue), itself where that tells nothing.
func harnessArgumentsRefused(refusal error, err error, v any) error {
	if issue := ToolArgumentsIssue(err, v); issue != "" {
		return refusalSaying(refusal, refusal.Error()+": "+issue)
	}
	return refusal
}
