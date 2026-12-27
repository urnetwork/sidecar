//go:build !ios_extension && !sidecar_http

// Pruning the first pass (DESIGN-COMPUTE §35.7, D-DUE-4). An agent asked to
// trim its own patch removes little and often breaks it, so the Harness reverts
// the first pass's hunks one at a time and keeps each revert whose checks still
// pass. No model call and no model text takes part. Each try is rebuilt from
// the tree the run started with, so an earlier revert cannot shift a later one.
package sidecar

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The title of a later item the Harness carries out itself, which names the run's own change and nothing else. Any other
// item that starts with the word, such as pruning old sessions, is work for the agent.
var harnessPruneItem = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^prun(?:e|ing) (?:the|this|my) (?:first[- ]pass(?:['’]s)?(?: (?:changes?|diff|patch|hunks))?|(?:changes?|diff|patch|hunks)(?: (?:from|in|of) the first pass)?)\.?$`)
})

// One changed place in one file, as git reports it with no context lines.
type harnessHunk struct {
	path string
	// The file's lines before its first hunk, up to and with its +++ line.
	header []string
	// The file is new in the change, so without its hunk it goes.
	created  bool
	oldStart int
	oldCount int
	newStart int
	newCount int
	lines    []string
}

var harnessHunkPlace = &lazyRegexp{expression: `^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@`}

// Split a change into its hunks. A binary, renamed or mode-only change has none
// and a path a command can't name literally is left out, so neither is touched.
func harnessParseHunks(change string) []harnessHunk {
	var hunks []harnessHunk
	var file harnessHunk
	number := func(text string) int {
		if text == "" {
			return 1
		}
		value, _ := strconv.Atoi(text)
		return value
	}
	open := false
	for line := range strings.Lines(change) {
		if strings.HasPrefix(line, "diff --git ") {
			file, open = harnessHunk{}, false
		}
		if place := harnessHunkPlace.FindStringSubmatch(line); place != nil {
			open = file.path != "" && harnessCheckoutPath.MatchString(file.path)
			if open {
				hunk := file
				hunk.oldStart, hunk.oldCount = number(place[1]), number(place[2])
				hunk.newStart, hunk.newCount = number(place[3]), number(place[4])
				hunks = append(hunks, hunk)
			}
			continue
		}
		if open {
			hunk := &hunks[len(hunks)-1]
			hunk.lines = append(hunk.lines, line)
			continue
		}
		file.header = append(slices.Clip(file.header), line)
		if name, ok := strings.CutPrefix(line, "--- a/"); ok {
			file.path = strings.TrimSuffix(name, "\n")
		}
		if name, ok := strings.CutPrefix(line, "+++ b/"); ok {
			file.path = strings.TrimSuffix(name, "\n")
		}
		file.created = file.created || line == "--- /dev/null\n"
	}
	return hunks
}

// Write the change again without the hunks left out. The new line numbers are
// counted from the hunks that remain, since git places a hunk with no context
// by its number alone.
func harnessHunkPatch(hunks []harnessHunk, without map[int]bool) string {
	var patch strings.Builder
	path, delta := "", 0
	for i, hunk := range hunks {
		if without[i] {
			continue
		}
		if hunk.path != path {
			path, delta = hunk.path, 0
			patch.WriteString(strings.Join(hunk.header, ""))
		}
		start := hunk.oldStart + delta
		if hunk.oldCount == 0 {
			start++
		}
		if hunk.newCount == 0 {
			start--
		}
		fmt.Fprintf(&patch, "@@ -%d,%d +%d,%d @@\n%s", hunk.oldStart, hunk.oldCount, start, hunk.newCount, strings.Join(hunk.lines, ""))
		delta += hunk.newCount - hunk.oldCount
	}
	return patch.String()
}

// The change between two trees, apart from any test.
func (self *harnessAgent) checkoutHunks(ctx context.Context, from, to string) ([]harnessHunk, error) {
	excluded := strings.ReplaceAll(harnessCheckoutTests, "':(glob,icase)", "':(exclude,glob,icase)")
	change, err := self.checkoutCommand(ctx, "g diff --no-ext-diff --no-textconv --no-renames --no-color --src-prefix=a/ --dst-prefix=b/ --full-index -U0 "+from+" "+to+excluded)
	if err != nil {
		return nil, err
	}
	return harnessParseHunks(change), nil
}

// Put the candidate at the last checkpoint with the chosen hunks reverted. The
// patch travels as base64, so no byte of it can reach the shell. What the last
// try's checks built goes first: two tries a second apart can write a file of
// one size, and Python would then run the earlier try's bytecode for the later.
func (self *harnessAgent) buildPruned(ctx context.Context, hunks []harnessHunk, without map[int]bool) error {
	c := self.delivery.checkout
	command := "g clean -ffdxq\ng read-tree --reset -u " + c.parent + "\n"
	seen := map[string]bool{}
	for _, hunk := range hunks {
		if seen[hunk.path] {
			continue
		}
		seen[hunk.path] = true
		if hunk.created {
			command += "g rm -q -f --ignore-unmatch -- '" + hunk.path + "'\n"
		} else {
			command += "g checkout -q " + c.original + " -- '" + hunk.path + "'\n"
		}
	}
	if patch := harnessHunkPatch(hunks, without); patch != "" {
		command += "printf %s '" + base64.StdEncoding.EncodeToString([]byte(patch)) + "' | base64 -d | g apply --unidiff-zero --whitespace=nowarn -"
	}
	_, err := self.checkoutCommand(ctx, command)
	return err
}

// Revert each hunk once in the open candidate, and leave verified at the best
// checked tree. The deadline ends the item with the reverts already proven.
func (self *harnessAgent) pruneFirstPass(ctx context.Context) harnessOutcome {
	c := self.delivery.checkout
	hunks, err := self.checkoutHunks(ctx, c.original, c.first)
	if err != nil {
		return harnessOutcome{status: "failed", detail: "The first pass's change could not be read."}
	}
	// A file that a later item changed since is that item's work.
	since, err := self.checkoutHunks(ctx, c.first, c.parent)
	if err != nil {
		return harnessOutcome{status: "failed", detail: "The last checkpoint could not be read."}
	}
	hunks = slices.DeleteFunc(hunks, func(hunk harnessHunk) bool {
		return slices.ContainsFunc(since, func(later harnessHunk) bool { return later.path == hunk.path })
	})
	without := map[int]bool{}
	best, tried, restored := "", 0, false
	for i := range hunks {
		if ctx.Err() != nil || self.deadlineSnapshot(self.harness.clock.Now()).Phase == "stop" {
			break
		}
		tried++
		without[i] = true
		passed := self.buildPruned(ctx, hunks, without) == nil && self.checkCheckout(ctx, "").status == "passed"
		if passed {
			best = c.verified
		} else {
			delete(without, i)
		}
		restored = !passed
	}
	// The files journaled with the checkpoint are read from the copy, which holds the last try whether it passed or not.
	if best != "" && restored && self.buildPruned(context.WithValue(ctx, harnessCheckoutSaveKey{}, true), hunks, without) != nil {
		c.verified = ""
		return harnessOutcome{status: "failed", detail: "The pruned change could not be put back in place."}
	}
	c.verified = best
	if best == "" {
		return harnessOutcome{status: "failed", detail: fmt.Sprintf("%d of %d changes tried, and the checks need each one.", tried, len(hunks))}
	}
	return harnessOutcome{status: "passed", detail: fmt.Sprintf("%d of %d changes reverted, %d restored, the checks passing after each", len(without), len(hunks), tried-len(without))}
}
