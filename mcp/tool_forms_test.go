//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"testing"
)

// What a member can't be called in an answer: a time that isn't RFC 3339, a repository that isn't by its name, and a size
// with its unit (DESIGN-COMPUTE §31.5's table; INTEGRATION.md SKL-20).
var testOtherForms = regexp.MustCompile(`(_ms|_millis|_nanos|_unix)$|^(repo_id|byte_count|modified|changed_seconds)$`)

// Each member of a schema that a tool's answer has in a form of its own.
func testOtherFormsOf(schema any, path string) []string {
	found := []string{}
	held, ok := schema.(map[string]any)
	if !ok {
		return found
	}
	if properties, ok := held["properties"].(map[string]any); ok {
		for name, inner := range properties {
			if testOtherForms.MatchString(name) {
				found = append(found, path+name)
			}
			found = append(found, testOtherFormsOf(inner, path+name+".")...)
		}
	}
	for _, key := range []string{"items", "additionalProperties"} {
		found = append(found, testOtherFormsOf(held[key], path)...)
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		if list, ok := held[key].([]any); ok {
			for _, inner := range list {
				found = append(found, testOtherFormsOf(inner, path)...)
			}
		}
	}
	return found
}

func TestNoToolAnswersAThingInAFormOfItsOwn(t *testing.T) {
	document := struct {
		Tools []struct {
			Name   string `json:"name"`
			Output any    `json:"output_schema"`
		} `json:"tools"`
	}{}
	encoded, err := os.ReadFile("catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &document); err != nil || len(document.Tools) == 0 {
		t.Fatalf("the catalog has %d tools: %v", len(document.Tools), err)
	}
	for _, tool := range document.Tools {
		if found := testOtherFormsOf(tool.Output, ""); len(found) != 0 {
			slices.Sort(found)
			t.Errorf("%s answers %q", tool.Name, found)
		}
	}
	if found := testOtherFormsOf(map[string]any{"properties": map[string]any{"rows": map[string]any{"items": map[string]any{"properties": map[string]any{"time_ms": true}}}}}, ""); len(found) != 1 {
		t.Fatalf("the check finds %q in a schema that has one", found)
	}
}

// A date's form is shown by an example: Gemma 4 never learned the letters of the other way (DESIGN-COMPUTE §31.5's table).
func TestNoToolShowsADateByLetters(t *testing.T) {
	encoded, err := os.ReadFile("catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, found := range regexp.MustCompile(`(?i)\byyyy`).FindAllIndex(encoded, -1) {
		t.Errorf("the catalog says %q", encoded[max(0, found[0]-60):min(len(encoded), found[1]+20)])
	}
}
