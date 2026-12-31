//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// What is near where rg or grep found nothing (harness_near.go), for a model's call and at a terminal.
//
//	read       a file that the search read is counted as it is read
//	ruled out  one that the index ruled out was never read. Its row says which letters stand side by side in it, so the
//	           files that have most of the words' come first, and some of them are read once the search is over: as the
//	           caller may read them, and under no mark or taint, so that one that would leave either is passed by
//	untrusted  what a stranger wrote is neither shown nor counted, also where the search includes it
//
// It changes nothing that the search answers, and says nothing where the search stopped at a limit.

package sidecar

import (
	"bytes"
	"context"
	"math"
	"path"
	"slices"
	"time"
)

type harnessRgNearSettings struct {
	// How many files that the index ruled out are looked at, and how many of them, how much and for how long are read.
	RuledOutCount int
	FileCount     int
	ByteCount     int64
	Time          time.Duration
}

func defaultHarnessRgNearSettings() *harnessRgNearSettings {
	return &harnessRgNearSettings{RuledOutCount: 100000, FileCount: 40, ByteCount: 2 * 1024 * 1024, Time: 500 * time.Millisecond}
}

// The count of one search. Nil counts nothing.
type harnessRgNear struct {
	settings *harnessRgNearSettings
	search   *harnessNearSearch
	// The files that the index ruled out, and how many there were.
	ruledOut      []*harnessRgRuledOut
	ruledOutCount int
}

type harnessRgRuledOut struct {
	ref    *rgEvsRef
	path   string
	shown  string
	shares []float64
}

// Begins to count for a search of patterns, nil where its caller or its output has no place for it.
func (self *harnessRgTool) nearOf(ctx context.Context, patterns []string, fixed bool, plainBars bool, args *rgArgs, plan *rgWalkPlan) *harnessRgNear {
	if !self.near || args.InvertMatch || args.Quiet || args.Mode == rgArgsModeFiles || args.Mode == rgArgsModeFilesWithoutMatch || args.Mode == rgArgsModeJson || len(patterns) == 0 {
		return nil
	}
	check := func(line string) string {
		clean, err := self.redact(ctx, []byte(line))
		if err != nil || self.isWithheld([]byte(line), clean) {
			return ""
		}
		return string(clean)
	}
	near := &harnessRgNear{settings: defaultHarnessRgNearSettings(),
		search: newHarnessNearSearch(&HarnessScriptSearch{Patterns: patterns, Fixed: fixed, PlainBars: plainBars, Places: args.Paths}, DefaultHarnessNearSettings(), check, nil)}
	if len(near.search.words) == 0 {
		return nil
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return near
	}
	wordKeys := []indexKeySet{}
	for _, word := range near.search.words {
		folded, err := normalizer.normalize([]byte(word))
		if err != nil {
			return near
		}
		wordKeys = append(wordKeys, indexTrigrams(folded))
	}
	if plan != nil {
		for _, root := range plan.roots {
			if directory, ok := root.(*rgEvsDirectory); ok && directory.ref.candidates != nil {
				directory.ref.candidates.nearKeys = wordKeys
			}
		}
	}
	return near
}

// Begins to count the lines that a model's search finds, nil for one that prints no whole lines or that asks for whole words.
func (self *harnessRgTool) numbersOf(patterns []string, fixed bool, args *rgArgs) *harnessNumberSearch {
	if !self.near || self.apart || args.InvertMatch || args.Quiet || args.OnlyMatching || args.Multiline || args.WordRegexp || args.LineRegexp || args.Mode != rgArgsModeLines {
		return nil
	}
	return newHarnessNumberSearch(patterns, fixed)
}

// Says how many of the lines have the number only as part of a longer one, with the call that leaves them out.
func (self *harnessRgTool) sayNumbers(numbers *harnessNumberSearch, argv []string, output *harnessRgOutput) {
	call := any(&RgArgs{Args: append([]string{"-w"}, argv...)})
	if self.piGrep != nil {
		call = self.piGrep.wholeNumber()
	}
	text := numbers.said(call)
	if text == "" || output.stop != "" || self.isWithheld([]byte(text), []byte(text)) {
		return
	}
	if text = harnessOwnLines(text) + "\n"; len(text) < output.room() && output.take(uint64(len(text))) {
		output.near = text
	}
}

// Whether a line as it was read, and as the live check left it, may not be shown at all.
func (self *harnessRgTool) isWithheld(line []byte, clean []byte) bool {
	access := self.nearAccess
	return access != nil && (access.Secret != nil && access.Secret(line) || access.Shown != nil && access.Shown(clean))
}

// Counts a file that was read and that nothing was found in.
func (self *harnessRgNear) read(name string, content []byte) {
	if self == nil {
		return
	}
	self.search.File(name)
	if 0 <= bytes.IndexByte(content[:min(len(content), 8*1024)], 0) {
		return
	}
	number := 0
	for line := range bytes.Lines(content) {
		if number += 1; self.search.isFull {
			return
		}
		self.search.Line(number, line)
	}
}

// Notes a file that the index ruled out.
func (self *harnessRgNear) rules(directory *rgEvsDirectory, file rgWalkFile) {
	if self == nil {
		return
	}
	self.ruledOutCount += 1
	if shares := directory.ref.candidates.verdicts[file.HeldPath].nearShares; shares != nil && len(self.ruledOut) < self.settings.RuledOutCount {
		self.ruledOut = append(self.ruledOut, &harnessRgRuledOut{ref: directory.ref, path: file.HeldPath, shown: file.DisplayPath, shares: shares})
	}
}

// Reads those of the files that the index ruled out that have most of the words' letters, rare words before common ones.
func (self *harnessRgNear) readRuledOut(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.Time)
	defer cancel()
	wordCounts := make([]int, len(self.search.words))
	for _, file := range self.ruledOut {
		for i, share := range file.shares {
			if share == 1 {
				wordCounts[i] += 1
			}
		}
	}
	weights := map[*harnessRgRuledOut]float64{}
	for _, file := range self.ruledOut {
		for i, share := range file.shares {
			if share < 1 {
				// a part of a word's letters is a word like it at best
				share *= share / 2
			}
			weights[file] += share * math.Log(1+float64(len(self.ruledOut))/float64(max(1, wordCounts[i])))
		}
	}
	files := slices.DeleteFunc(slices.Clone(self.ruledOut), func(file *harnessRgRuledOut) bool { return weights[file] == 0 })
	slices.SortStableFunc(files, func(a *harnessRgRuledOut, b *harnessRgRuledOut) int {
		switch {
		case weights[b] < weights[a]:
			return -1
		case weights[a] < weights[b]:
			return 1
		}
		return 0
	})
	remaining := self.settings.ByteCount
	for _, file := range files[:min(len(files), self.settings.FileCount)] {
		if remaining <= 0 || ctx.Err() != nil {
			return
		}
		// as the search read it, but that nothing of it may mark or taint
		quiet, access := *file.ref, *file.ref.access
		access.Mark, access.Taint = nil, nil
		quiet.access, quiet.include, quiet.filesOnly, quiet.negative, quiet.query = &access, false, false, false, &SearchQuery{}
		read, err := (&rgEvsDirectory{ref: &quiet, dir: path.Dir(file.path)}).readFileCounted(ctx, path.Base(file.path), remaining)
		if !read.cached {
			remaining -= read.byteCount
		}
		if err != nil {
			continue
		}
		content, err := file.ref.args.searchText(read.content)
		if err != nil {
			continue
		}
		self.read(file.shown, content)
	}
}

// Says what is near, once the search is over.
func (self *harnessRgTool) sayNear(ctx context.Context, near *harnessRgNear, output *harnessRgOutput) {
	if near == nil || output.matched || output.failed || output.stop != "" || ctx.Err() != nil {
		return
	}
	near.readRuledOut(ctx)
	near.search.passedCount = near.ruledOutCount - len(near.ruledOut)
	for _, file := range near.ruledOut {
		if !slices.Contains(near.search.names, file.shown) {
			near.search.passedCount += 1
		}
	}
	text := near.search.text(DefaultHarnessNoteSettings(), nil)
	if text == "" || self.isWithheld([]byte(text), []byte(text)) {
		return
	}
	// room for all of it, and more, or taking it would end the search at its limit
	if text = harnessOwnLines(text) + "\n"; len(text) < output.room() && output.take(uint64(len(text))) {
		output.near = text
	}
}
