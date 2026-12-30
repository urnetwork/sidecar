//go:build !ios_extension && !sidecar_http

// What is near a search of names that found nothing (harness_near.go; DESIGN-COMPUTE §39.7): the names that have some of its
// words, or words like them. Each word's beginning is looked for as the search looks for all of it, by the same finder over
// the same names, so that what that withholds is neither told nor counted here.

package sidecar

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"
	"unicode"
)

// "" where nothing is near. What only a mark on the run would show is left out.
func nearFileNames(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, sets []*fileNameSet) string {
	search := &HarnessScriptSearch{Patterns: []string{cmp.Or(args.Query, args.Pattern)}, Names: true}
	near := newHarnessNearSearch(search, DefaultHarnessNearSettings(), func(text string) string { return text }, nil)
	near.isPart = true
	if near.isEnding {
		return ""
	}
	paths, isCut := map[string]bool{}, false
	for _, word := range near.words {
		stem := []rune(word)
		if len(stem) < 3 {
			continue
		}
		// washer is near to washing by the letters that both begin with
		stem = stem[:max(min(len(stem), 4), len(stem)-3)]
		glob := "*"
		for _, letter := range stem {
			glob += "[" + string(letter) + string(unicode.ToUpper(letter)) + "]"
		}
		found, err := findFileNames(ctx, FileFindArgs{Pattern: glob + "*", Path: args.Path, Repo: args.Repo}, settings, now, sets, &fileFindAccess{})
		if err != nil || found.Private {
			continue
		}
		isCut = isCut || 0 < found.Remaining
		for _, match := range found.Files {
			paths[match.Path] = true
		}
	}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		near.File(path)
	}
	// a count of what was cut would be wrong
	near.isFull = near.isFull || isCut
	if !near.hasNear() {
		return ""
	}
	return near.text(DefaultHarnessNoteSettings(), nil)
}
