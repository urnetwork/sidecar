// Exercise the per-release training checks without contacting a vendor.
package conformance

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A setting shared by two texts must name both when it changes. The three unresolved
// questions are returned even when all the words still match.
func TestTrainingPagesPerRelease(t *testing.T) {
	pages := DefaultTrainingPages()
	fixtures := map[string]string{}
	names := map[string]bool{}
	var openai string
	for _, page := range pages {
		fixtures[page.Url] = strings.Join(page.Words, "\n")
		for _, id := range page.TextIds {
			names[id] = true
		}
		if slices.Contains(page.Words, "Improve the model for everyone") {
			openai = page.Url
		}
	}
	for _, id := range []string{"harness:claude", "harness:codex", "harness:grok", "harness:agy", "harness:gemini", "harness:copilot", "plan:chatgpt", "plan:grok", "plan:google"} {
		if !names[id] {
			t.Errorf("missing coverage for %s", id)
		}
	}
	reads := 0
	read := func(ctx context.Context, url string) (string, error) {
		reads++
		if page, ok := fixtures[url]; ok {
			return page, nil
		}
		return "", errors.New("page unavailable")
	}
	review, err := CheckTrainingPages(t.Context(), pages, read)
	if err != nil || len(review) != 3 || reads != len(pages) {
		t.Fatalf("first release read %d, review %d, error %v", reads, len(review), err)
	}
	fixtures[openai] = strings.ReplaceAll(fixtures[openai], "Improve the model for everyone", "renamed setting")
	_, err = CheckTrainingPages(t.Context(), pages, read)
	if err == nil || reads != 2*len(pages) {
		t.Fatal("changed setting not checked again")
	}
	for _, want := range []string{"harness:codex", "plan:chatgpt", "Improve the model for everyone"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q from %v", want, err)
		}
	}
	delete(fixtures, openai)
	_, err = CheckTrainingPages(t.Context(), pages, read)
	if err == nil || !strings.Contains(err.Error(), "page unavailable") {
		t.Fatal("missing page read clean")
	}
}

// Default changes matter even when a setting retains its name. Never accept no evidence.
func TestTrainingPagesDefaultDrift(t *testing.T) {
	pages := []TrainingPage{{Url: "fixture", TextIds: []string{"plan:chatgpt"}, Words: []string{"setting", "enabled by default"}}}
	_, err := CheckTrainingPages(t.Context(), pages, func(context.Context, string) (string, error) { return "setting disabled by default", nil })
	if err == nil || !strings.Contains(err.Error(), "enabled by default") {
		t.Fatalf("default drift: %v", err)
	}
	if _, err := CheckTrainingPages(t.Context(), nil, nil); err == nil {
		t.Fatal("empty check passed")
	}
}
