//go:build !ios_extension && !sidecar_http

// Rename detection (DESIGN-COMPUTE §13.4's renames row; GIT-M13-04): which deleted file became which added one, as
// stock git pairs them by default in diff, status and log --stat, so the pairs and their scores read as git's. The
// rules are git's documented ones (gitdiffcore(7), diff.renameLimit), written here in this package's own terms; none
// is a translation of git's C source:
//
//	candidates  each deleted file a source and each added file a destination, both in path order; a source is
//	            taken by one destination at most, since the bundled git detects renames and never copies
//	identical   first, a destination takes a source holding its own blob: regular files whatever their modes, a link
//	            or a gitlink only of its own mode; of several, one with the same basename before one without, the
//	            first in path order on a tie, at most RenameIdenticalCount looked at
//	basenames   then a source and a destination whose basename each side's remaining files hold once are compared,
//	            and paired where their similarity reaches RenameSimilarityPercent plus RenameBasenameFactorPercent
//	            of the rest of the way to 100 (75% by default)
//	similar     then every remaining pair is scored, unless destinations times sources pass the limit squared
//	            (RenameDiffLimit in diff and status, RenameMergeLimit in merge), when it warns as git does and stops;
//	            each destination keeps its RenameCandidateCount best sources, all destinations' kept candidates are
//	            ordered by score and then a shared basename, ties in destination order, and taken best first while
//	            they reach RenameSimilarityPercent
//	score       regular files alone, on git's scale of 60,000: zero where the sizes differ by more than the
//	            threshold allows; else each file read as a profile of spans, a span ending at an LF or after
//	            RenameSpanByteCount bytes (a text file's CR before an LF left out), its bytes counted under one of
//	            RenameSpanBuckets buckets by a hash of the span; the bytes the destination's profile shares with the
//	            source's, bucket by bucket, over the larger file's size
//
// A file is text for the CR rule as for the diff (GitSettings.BinarySniffByteCount). The span hash's arithmetic is
// part of the score's definition, as git computes it, so the scores agree. Not safe for concurrent use: a finder
// keeps each blob's profile for its one run.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// The similarity scale: a score of 60,000 is two identical files, so a percent is a score times 100 over it.
const gitRenameMaxScore = 60000

// The span hash's multiplier, part of the score's definition.
const gitRenameSpanMultiplier = 0x61

// What rename detection reads of a blob: its bytes.
type gitRenameLoader func(ctx context.Context, oid EvsGitOid) ([]byte, error)

// One candidate of a destination's list: its source, its score and whether the two share a basename.
type gitRenameCandidate struct {
	destination int
	source      int
	score       int
	sameName    bool
}

// Whether a sorts before b among the kept candidates: a higher score first, then a shared basename; an empty slot
// (destination -1) last.
func gitRenameCandidateBefore(a gitRenameCandidate, b gitRenameCandidate) bool {
	switch {
	case a.destination < 0 || b.destination < 0:
		return 0 <= a.destination && b.destination < 0
	case a.score != b.score:
		return b.score < a.score
	}
	return a.sameName && !b.sameName
}

// One run of rename detection over one diff's files.
type gitRenameFinder struct {
	settings *GitSettings
	load     gitRenameLoader
	// the deleted and added files, in path order, and what took each
	sources      []*GitDiffFile
	destinations []*GitDiffFile
	sourceTaken  []bool
	pairedWith   []int
	pairScores   []int
	// each blob's span profile and size, read once
	profiles map[EvsGitOid]map[uint32]uint32
	sizes    map[EvsGitOid]int64
}

// The files with renames found among their deletions and additions (see the file header): each paired destination
// turned into a rename from its source, in the destination's place, and the source's deletion dropped; and the
// warnings git prints where the pairs passed limit and the similar pass was skipped. A limit of 0 or less is
// unlimited.
func GitRenames(ctx context.Context, files []*GitDiffFile, load gitRenameLoader, limit int, settings *GitSettings) ([]*GitDiffFile, []string, error) {
	finder := &gitRenameFinder{settings: settings, load: load, profiles: map[EvsGitOid]map[uint32]uint32{}, sizes: map[EvsGitOid]int64{}}
	for _, file := range files {
		switch file.Status {
		case GitDiffDeleted:
			finder.sources = append(finder.sources, file)
		case GitDiffAdded:
			finder.destinations = append(finder.destinations, file)
		}
	}
	if len(finder.sources) == 0 || len(finder.destinations) == 0 {
		return files, nil, nil
	}
	finder.sourceTaken = make([]bool, len(finder.sources))
	finder.pairedWith = make([]int, len(finder.destinations))
	finder.pairScores = make([]int, len(finder.destinations))
	for i := range finder.pairedWith {
		finder.pairedWith[i] = -1
	}
	finder.identical()
	if err := finder.basenames(ctx); err != nil {
		return nil, nil, err
	}
	warnings, err := finder.similar(ctx, limit)
	if err != nil {
		return nil, nil, err
	}
	// each paired destination in its own place, now its source's rename; each taken source's deletion gone
	taken := map[*GitDiffFile]bool{}
	for i, source := range finder.sources {
		if finder.sourceTaken[i] {
			taken[source] = true
		}
	}
	paired := map[*GitDiffFile]int{}
	for i, destination := range finder.destinations {
		if finder.pairedWith[i] != -1 {
			paired[destination] = i
		}
	}
	out := make([]*GitDiffFile, 0, len(files))
	for _, file := range files {
		if taken[file] {
			continue
		}
		if i, ok := paired[file]; ok {
			source := finder.sources[finder.pairedWith[i]]
			file.Status = GitDiffRenamed
			file.OldPath, file.OldMode, file.OldOid, file.oldContent = source.OldPath, source.OldMode, source.OldOid, nil
			file.Score = finder.pairScores[i]
		}
		out = append(out, file)
	}
	return out, warnings, nil
}

// Pairs destination with source at score.
func (self *gitRenameFinder) pair(destination int, source int, score int) {
	self.pairedWith[destination], self.pairScores[destination] = source, score
	self.sourceTaken[source] = true
}

// The identical pass (see the file header).
func (self *gitRenameFinder) identical() {
	for d, destination := range self.destinations {
		best, bestSameName, looked := -1, false, 0
		for s, source := range self.sources {
			if self.sourceTaken[s] || *source.OldOid != *destination.NewOid {
				continue
			}
			if (!gitRenameRegular(source.OldMode) || !gitRenameRegular(destination.NewMode)) && source.OldMode != destination.NewMode {
				continue
			}
			sameName := gitRenameBasename(source.OldPath) == gitRenameBasename(destination.NewPath)
			if best == -1 || (sameName && !bestSameName) {
				best, bestSameName = s, sameName
			}
			looked += 1
			if bestSameName || looked == self.settings.RenameIdenticalCount {
				break
			}
		}
		if best != -1 {
			self.pair(d, best, gitRenameMaxScore)
		}
	}
}

// The basenames pass (see the file header): only a basename that one remaining source and one open destination hold.
func (self *gitRenameFinder) basenames(ctx context.Context) error {
	minimum := self.minimumScore()
	minimum += self.settings.RenameBasenameFactorPercent * (gitRenameMaxScore - minimum) / 100
	// each basename's one file on each side, or -1 where it has several
	only := func(count int, open func(int) bool, path func(int) string) map[string]int {
		names := map[string]int{}
		for i := range count {
			if !open(i) {
				continue
			}
			name := gitRenameBasename(path(i))
			if _, seen := names[name]; seen {
				names[name] = -1
				continue
			}
			names[name] = i
		}
		return names
	}
	sourceNames := only(len(self.sources), func(i int) bool { return !self.sourceTaken[i] }, func(i int) string { return self.sources[i].OldPath })
	destinationNames := only(len(self.destinations), func(i int) bool { return self.pairedWith[i] == -1 }, func(i int) string { return self.destinations[i].NewPath })
	for s, source := range self.sources {
		if self.sourceTaken[s] {
			continue
		}
		name := gitRenameBasename(source.OldPath)
		d, ok := destinationNames[name]
		if !ok || d == -1 || sourceNames[name] != s || self.pairedWith[d] != -1 {
			continue
		}
		score, err := self.score(ctx, source, self.destinations[d], minimum)
		if err != nil {
			return err
		}
		if minimum <= score {
			self.pair(d, s, score)
		}
	}
	return nil
}

// The similar pass (see the file header), and its warnings where it is skipped.
func (self *gitRenameFinder) similar(ctx context.Context, limit int) ([]string, error) {
	opens, remaining := []int{}, []int{}
	for d := range self.destinations {
		if self.pairedWith[d] == -1 {
			opens = append(opens, d)
		}
	}
	for s := range self.sources {
		if !self.sourceTaken[s] {
			remaining = append(remaining, s)
		}
	}
	if len(opens) == 0 || len(remaining) == 0 {
		return nil, nil
	}
	if 0 < limit && int64(limit)*int64(limit) < int64(len(opens))*int64(len(remaining)) {
		variable := "diff.renameLimit"
		if limit == self.settings.RenameMergeLimit && limit != self.settings.RenameDiffLimit {
			variable = "merge.renameLimit"
		}
		return []string{
			"warning: exhaustive rename detection was skipped due to too many files.",
			fmt.Sprintf("warning: you may want to set your %s variable to at least %d and retry the command.", variable, max(len(opens), len(remaining))),
		}, nil
	}
	minimum := self.minimumScore()
	keep := max(1, self.settings.RenameCandidateCount)
	candidates := make([]gitRenameCandidate, 0, keep*len(opens))
	for _, d := range opens {
		destination := self.destinations[d]
		kept := make([]gitRenameCandidate, keep)
		for i := range kept {
			kept[i].destination = -1
		}
		for _, s := range remaining {
			source := self.sources[s]
			score, err := self.score(ctx, source, destination, minimum)
			if err != nil {
				return nil, err
			}
			candidate := gitRenameCandidate{
				destination: d, source: s, score: score,
				sameName: gitRenameBasename(source.OldPath) == gitRenameBasename(destination.NewPath),
			}
			// the candidate takes the slot of the worst kept one it beats, the first of equally worst ones
			worst := 0
			for i := 1; i < len(kept); i += 1 {
				if gitRenameCandidateBefore(kept[worst], kept[i]) {
					worst = i
				}
			}
			if gitRenameCandidateBefore(candidate, kept[worst]) {
				kept[worst] = candidate
			}
		}
		candidates = append(candidates, kept...)
	}
	slices.SortStableFunc(candidates, func(a gitRenameCandidate, b gitRenameCandidate) int {
		switch {
		case gitRenameCandidateBefore(a, b):
			return -1
		case gitRenameCandidateBefore(b, a):
			return 1
		}
		return 0
	})
	for _, candidate := range candidates {
		if candidate.destination < 0 || candidate.score < minimum {
			break
		}
		if self.pairedWith[candidate.destination] != -1 || self.sourceTaken[candidate.source] {
			continue
		}
		self.pair(candidate.destination, candidate.source, candidate.score)
	}
	return nil, nil
}

// The score a pair must reach to be a rename.
func (self *gitRenameFinder) minimumScore() int {
	return self.settings.RenameSimilarityPercent * gitRenameMaxScore / 100
}

// The pair's score (see the file header's score row); 0 where either is no regular file, or where their sizes are
// too far apart to reach minimum.
func (self *gitRenameFinder) score(ctx context.Context, source *GitDiffFile, destination *GitDiffFile, minimum int) (int, error) {
	if !gitRenameRegular(source.OldMode) || !gitRenameRegular(destination.NewMode) {
		return 0, nil
	}
	sourceProfile, err := self.profile(ctx, *source.OldOid)
	if err != nil {
		return 0, err
	}
	destinationProfile, err := self.profile(ctx, *destination.NewOid)
	if err != nil {
		return 0, err
	}
	sourceSize, destinationSize := self.sizes[*source.OldOid], self.sizes[*destination.NewOid]
	larger, smaller := max(sourceSize, destinationSize), min(sourceSize, destinationSize)
	// the size difference alone must leave room for minimum: larger - smaller at most (1 - minimum) of larger
	if larger*int64(gitRenameMaxScore-minimum) < (larger-smaller)*gitRenameMaxScore || destinationSize == 0 {
		return 0, nil
	}
	shared := int64(0)
	for bucket, count := range sourceProfile {
		shared += int64(min(count, destinationProfile[bucket]))
	}
	return int(shared * gitRenameMaxScore / larger), nil
}

// A blob's span profile (see the file header's score row), read once.
func (self *gitRenameFinder) profile(ctx context.Context, oid EvsGitOid) (map[uint32]uint32, error) {
	if profile, ok := self.profiles[oid]; ok {
		return profile, nil
	}
	content, err := self.load(ctx, oid)
	if err != nil {
		return nil, err
	}
	text := !gitDiffBinary(content, self.settings)
	spanMax := uint32(max(1, self.settings.RenameSpanByteCount))
	buckets := uint32(max(1, self.settings.RenameSpanBuckets))
	profile := map[uint32]uint32{}
	// the span's hash runs as a 64-bit value kept in two 32-bit halves, each turned 7 bits into the other per byte
	first, second, length := uint32(0), uint32(0), uint32(0)
	end := func() {
		profile[(first+second*gitRenameSpanMultiplier)%buckets] += length
		first, second, length = 0, 0, 0
	}
	for i, c := range content {
		if text && c == '\r' && i+1 < len(content) && content[i+1] == '\n' {
			continue
		}
		first, second = ((first<<7)^(second>>25))+uint32(c), (second<<7)^(first>>25)
		length += 1
		if length == spanMax || c == '\n' {
			end()
		}
	}
	if 0 < length {
		end()
	}
	self.profiles[oid] = profile
	self.sizes[oid] = int64(len(content))
	return profile, nil
}

// Whether a mode is a regular file's.
func gitRenameRegular(mode uint32) bool {
	return mode == EvsGitModeFile || mode == EvsGitModeExecutable || mode == EvsGitModeFileGroupWritable
}

// What follows a path's last slash.
func gitRenameBasename(path string) string {
	return path[strings.LastIndexByte(path, '/')+1:]
}
