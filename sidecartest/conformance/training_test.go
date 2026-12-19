// Exercise the per-release training checks without contacting a vendor.
package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// Visible excerpts from the local research notes, kept apart from the expectations. The handoff names
// the required pages, including those that leave a question open.
func testTrainingFixtures(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/training_pages.json")
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{}
	if err := json.Unmarshal(data, &pages); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile("../../FRONTIER-LABS-HANDOFF.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(data), "## The pages the texts rest on")
	if !ok {
		t.Fatal("missing release page list")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	for line := range strings.SplitSeq(section, "\n") {
		if _, link, found := strings.Cut(line, "]("); found {
			url, _, _ := strings.Cut(link, ")")
			if pages[url] == "" {
				t.Errorf("no release page for %s", url)
			}
		}
	}
	return pages
}

// A setting shared by two texts must name both when it changes. The three unresolved
// questions are returned even when all the words still match.
func TestTrainingPagesPerRelease(t *testing.T) {
	pages := DefaultTrainingPages()
	fixtures := testTrainingFixtures(t)
	names := map[string]bool{}
	var openai string
	seen := map[string]bool{}
	for _, page := range pages {
		if seen[page.Url] {
			t.Fatalf("duplicate source %s", page.Url)
		}
		seen[page.Url] = true
		for _, id := range page.TextIds {
			names[id] = true
		}
		if slices.Contains(page.Words, "Improve the model for everyone") {
			openai = page.Url
		}
	}
	for url := range fixtures {
		if !seen[url] {
			t.Errorf("no check for %s", url)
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
	for _, id := range []string{"plan:chatgpt", "harness:grok", "harness:agy"} {
		if !slices.ContainsFunc(review, func(page TrainingPage) bool { return slices.Contains(page.TextIds, id) }) {
			t.Errorf("no K-136 review for %s", id)
		}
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

// A release read must cover the entire set. In particular, an interrupted last page is incomplete.
func TestTrainingPagesIncompleteRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pages := []TrainingPage{{Url: "fixture", TextIds: []string{"harness:codex"}, Words: []string{"Data controls"}}}
	_, err := CheckTrainingPages(ctx, pages, func(context.Context, string) (string, error) {
		cancel()
		return "Data controls", nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted final read: %v", err)
	}
	pages[0].TextIds = []string{" "}
	_, err = CheckTrainingPages(t.Context(), pages, func(context.Context, string) (string, error) {
		t.Fatal("tried to check an unnamed disclosure")
		return "", nil
	})
	if err == nil {
		t.Fatal("a missing disclosure id passed")
	}
}
