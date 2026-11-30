//go:build !ios_extension && !sidecar_http

// The three-way line merge (DESIGN-COMPUTE §13.5's merge row; R-GIT-3; GIT-M13-06): one file's base, ours and theirs
// merged as stock git's default merge merges a text, with diff3 conflict markers. Each step is written here in this
// package's own terms from the procedure's published rules, never translated from git's source (QD-1456):
//
//	lines      each text cut after every LF, a last line without one kept, as the line diff cuts them
//	matching   the base against each side by the histogram method git's ort merges use (Bram Cohen's patience diff
//	           widened to lines that occur rarely): in a region, the base's lines are counted; each line of the side,
//	           in order, that the base holds at most as often as the best count so far is tried at each place the
//	           base holds it, after the last match tried there, and the match is grown both ways over equal lines;
//	           a match is kept where it is longer than the kept one or where the fewest occurrences among its base
//	           lines is lower, and the side's scan goes on past the longest match the line made. The kept match
//	           splits the region and both halves are matched the same way. A region with no common line is changed
//	           whole; one whose common lines all occur more than MergeHistogramCount times is matched by the line
//	           diff's Myers search instead (gitLineTexts.search, its own ends and thinning taken on the region alone)
//	sliding    each text's runs of changed lines slid against the other's as the diff slides them, but with no indent
//	           rule: a run that lines up with no change of the other text stays at its lowest place
//	regions    both sides' changes walked in base order: a change the other side does not touch, its base lines ending
//	           before the other's begin, is taken from its side; changes that overlap or touch are one conflict over
//	           the base lines either covers, each side's lines widened by the base lines the other covers beyond its
//	           own; two changes with the same base lines and the same new lines are no conflict and taken once. A
//	           region that begins at or before the end of the region before it, on either side, joins it, and a join
//	           of two kinds is a conflict
//	text       ours' lines outside the regions; a theirs region's lines in its place; a conflict as `<<<<<<< ours`,
//	           ours' lines, `||||||| base`, the base's lines, `=======`, theirs' lines and `>>>>>>> theirs`, each part's
//	           last line given an end where it has none; markers end in CRLF where ours' line before the conflict and
//	           theirs' both end in CRLF or show no end, and the base's first line ends in CRLF
//
// A binary text is not merged here: the tree merge holds it to §13.5's rule (git_merge.go). Package functions are safe
// for concurrent use.

package sidecar

import (
	"bytes"
	"strings"
)

// What one text merge is given.
type gitMergeTextArgs struct {
	Base   []byte
	Ours   []byte
	Theirs []byte
	// The markers' labels, each "" for none.
	OursLabel   string
	BaseLabel   string
	TheirsLabel string
	// The markers' length.
	MarkerLength int
	Settings     *GitSettings
}

// One conflict of a merged text, for the UI's details: the line its `<<<<<<<` marker stands on in the merged text,
// 1-based, and each side's lines.
type GitMergeConflictRegion struct {
	Line   int      `json:"line"`
	Ours   []string `json:"ours"`
	Base   []string `json:"base"`
	Theirs []string `json:"theirs"`
}

// What one text merge came to.
type gitMergeTextResult struct {
	Content []byte
	// The conflicts, in order; none for a clean merge.
	Regions []*GitMergeConflictRegion
}

// Merges one text three ways: see the file header.
func gitMergeText(args *gitMergeTextArgs) *gitMergeTextResult {
	baseLines, oursLines, theirsLines := gitDiffRecords(args.Base), gitDiffRecords(args.Ours), gitDiffRecords(args.Theirs)
	oursChanges := gitMergeLineChanges(baseLines, oursLines, args.Settings)
	theirsChanges := gitMergeLineChanges(baseLines, theirsLines, args.Settings)
	regions := gitMergeRegions(oursChanges, theirsChanges, oursLines, theirsLines)
	return gitMergeAssemble(regions, baseLines, oursLines, theirsLines, args)
}

// Builds the texts a line matching works on: each distinct line one class, counted per text.
func gitLineTextsOf(one [][]byte, two [][]byte, settings *GitDiffSettings) *gitLineTexts {
	texts := &gitLineTexts{settings: settings, lines: [2][][]byte{one, two}}
	classIds := map[string]int{}
	for side := range 2 {
		texts.classes[side] = make([]int, len(texts.lines[side]))
		texts.changed[side] = make([]bool, len(texts.lines[side]))
		for i, line := range texts.lines[side] {
			class, ok := classIds[string(line)]
			if !ok {
				class = len(classIds)
				classIds[string(line)] = class
				texts.counts[0], texts.counts[1] = append(texts.counts[0], 0), append(texts.counts[1], 0)
			}
			texts.classes[side][i] = class
			texts.counts[side][class] += 1
		}
	}
	return texts
}

// The changes that turn base into side as a merge reads them: histogram matching, then sliding with no indent rule
// (see the file header).
func gitMergeLineChanges(base [][]byte, side [][]byte, settings *GitSettings) []gitDiffChange {
	texts := gitLineTextsOf(base, side, settings.Diff)
	matcher := &gitHistogram{texts: texts, settings: settings}
	matcher.match(0, len(base), 0, len(side))
	texts.noIndentRule = true
	texts.slide(0)
	texts.slide(1)
	return texts.changeRuns()
}

// The histogram matcher over a pair of texts: side 0 the base, side 1 the side merged.
type gitHistogram struct {
	texts    *gitLineTexts
	settings *GitSettings
}

// One match: the base's lines [base, baseEnd) equal to the side's [side, sideEnd).
type gitHistogramMatch struct {
	base    int
	baseEnd int
	side    int
	sideEnd int
}

// Marks the changed lines of the base's [baseStart, baseEnd) and the side's [sideStart, sideEnd): see the file
// header's matching row.
func (self *gitHistogram) match(baseStart int, baseEnd int, sideStart int, sideEnd int) {
	for {
		switch {
		case baseStart == baseEnd:
			for i := sideStart; i < sideEnd; i += 1 {
				self.texts.mark(1, i, true)
			}
			return
		case sideStart == sideEnd:
			for i := baseStart; i < baseEnd; i += 1 {
				self.texts.mark(0, i, true)
			}
			return
		}
		kept, found, myers := self.longest(baseStart, baseEnd, sideStart, sideEnd)
		switch {
		case myers:
			self.searchRegion(baseStart, baseEnd, sideStart, sideEnd)
			return
		case !found:
			for i := baseStart; i < baseEnd; i += 1 {
				self.texts.mark(0, i, true)
			}
			for i := sideStart; i < sideEnd; i += 1 {
				self.texts.mark(1, i, true)
			}
			return
		}
		// the part before the match, then the part after it, as a loop
		self.match(baseStart, kept.base, sideStart, kept.side)
		baseStart, sideStart = kept.baseEnd, kept.sideEnd
	}
}

// The match the region splits at, whether one was found, and whether the region is to be searched by Myers's method
// instead: its common lines all occur more often than MergeHistogramCount.
func (self *gitHistogram) longest(baseStart int, baseEnd int, sideStart int, sideEnd int) (gitHistogramMatch, bool, bool) {
	classes := self.texts.classes
	// where each class stands in the base's region, in order; how often is the length
	places := map[int][]int{}
	for i := baseStart; i < baseEnd; i += 1 {
		places[classes[0][i]] = append(places[classes[0][i]], i)
	}
	occurrences := func(i int) int {
		return len(places[classes[0][i]])
	}
	kept := gitHistogramMatch{}
	found := false
	// the kept match's span, its last line less its first, and the fewest occurrences among its base lines, which a
	// line must not pass to be tried: past MergeHistogramCount at first, so every line within it is
	keptSpan := 0
	keptCount := self.settings.MergeHistogramCount + 1
	common := false
	for i := sideStart; i < sideEnd; {
		next := i + 1
		held := places[classes[1][i]]
		if 0 < len(held) {
			common = true
		}
		if 0 < len(held) && len(held) <= keptCount {
			for at := 0; at < len(held); {
				first, firstSide := held[at], i
				last, lastSide := held[at], i
				least := len(held)
				for baseStart < first && sideStart < firstSide && classes[0][first-1] == classes[1][firstSide-1] {
					first, firstSide = first-1, firstSide-1
					least = min(least, occurrences(first))
				}
				for last+1 < baseEnd && lastSide+1 < sideEnd && classes[0][last+1] == classes[1][lastSide+1] {
					last, lastSide = last+1, lastSide+1
					least = min(least, occurrences(last))
				}
				next = max(next, lastSide+1)
				if keptSpan < last-first || least < keptCount {
					kept = gitHistogramMatch{base: first, baseEnd: last + 1, side: firstSide, sideEnd: lastSide + 1}
					keptSpan, keptCount, found = last-first, least, true
				}
				// the next place the base holds the line past this match
				for at < len(held) && held[at] <= last {
					at += 1
				}
			}
		}
		i = next
	}
	if common && self.settings.MergeHistogramCount < keptCount {
		return kept, found, true
	}
	return kept, found, false
}

// Marks the region's changed lines by the line diff's Myers search, its ends and thinning taken on the region alone,
// as a diff of the region's lines as two texts of their own.
func (self *gitHistogram) searchRegion(baseStart int, baseEnd int, sideStart int, sideEnd int) {
	region := gitLineTextsOf(self.texts.lines[0][baseStart:baseEnd], self.texts.lines[1][sideStart:sideEnd], self.texts.settings)
	region.search()
	for i := range baseEnd - baseStart {
		self.texts.mark(0, baseStart+i, region.marked(0, i))
	}
	for i := range sideEnd - sideStart {
		self.texts.mark(1, sideStart+i, region.marked(1, i))
	}
}

// What a merge region takes.
type gitMergeRegionKind int

const (
	gitMergeRegionConflict gitMergeRegionKind = iota
	gitMergeRegionOurs
	gitMergeRegionTheirs
)

// One region of a three-way merge: the base's lines from base, and the lines of ours and theirs that stand for them,
// each a start and a count, taken from one side or in conflict.
type gitMergeRegion struct {
	kind        gitMergeRegionKind
	base        int
	baseCount   int
	ours        int
	oursCount   int
	theirs      int
	theirsCount int
}

// The regions both sides' changes make: see the file header's regions row.
func gitMergeRegions(oursChanges []gitDiffChange, theirsChanges []gitDiffChange, oursLines [][]byte, theirsLines [][]byte) []*gitMergeRegion {
	regions := []*gitMergeRegion{}
	add := func(region *gitMergeRegion) {
		if 0 < len(regions) {
			last := regions[len(regions)-1]
			if region.ours <= last.ours+last.oursCount || region.theirs <= last.theirs+last.theirsCount {
				if region.kind != last.kind {
					last.kind = gitMergeRegionConflict
				}
				last.baseCount = region.base + region.baseCount - last.base
				last.oursCount = region.ours + region.oursCount - last.ours
				last.theirsCount = region.theirs + region.theirsCount - last.theirs
				return
			}
		}
		regions = append(regions, region)
	}
	// each side's lines past the base's where every change of that side taken so far is passed
	oursShift, theirsShift := 0, 0
	takeOurs := func(change gitDiffChange) {
		add(&gitMergeRegion{
			kind: gitMergeRegionOurs, base: change.Start1, baseCount: change.Count1, ours: change.Start2, oursCount: change.Count2,
			theirs: change.Start1 + theirsShift, theirsCount: change.Count1,
		})
	}
	takeTheirs := func(change gitDiffChange) {
		add(&gitMergeRegion{
			kind: gitMergeRegionTheirs, base: change.Start1, baseCount: change.Count1, ours: change.Start1 + oursShift,
			oursCount: change.Count1, theirs: change.Start2, theirsCount: change.Count2,
		})
	}
	same := func(ours gitDiffChange, theirs gitDiffChange) bool {
		if ours.Start1 != theirs.Start1 || ours.Count1 != theirs.Count1 || ours.Count2 != theirs.Count2 {
			return false
		}
		for i := range ours.Count2 {
			if !bytes.Equal(oursLines[ours.Start2+i], theirsLines[theirs.Start2+i]) {
				return false
			}
		}
		return true
	}
	at, theirsAt := 0, 0
	for at < len(oursChanges) && theirsAt < len(theirsChanges) {
		ours, theirs := oursChanges[at], theirsChanges[theirsAt]
		oursEnd, theirsEnd := ours.Start1+ours.Count1, theirs.Start1+theirs.Count1
		switch {
		case oursEnd < theirs.Start1:
			takeOurs(ours)
			oursShift += ours.Count2 - ours.Count1
			at += 1
			continue
		case theirsEnd < ours.Start1:
			takeTheirs(theirs)
			theirsShift += theirs.Count2 - theirs.Count1
			theirsAt += 1
			continue
		}
		if !same(ours, theirs) {
			start, end := min(ours.Start1, theirs.Start1), max(oursEnd, theirsEnd)
			region := &gitMergeRegion{
				kind: gitMergeRegionConflict, base: start, baseCount: end - start,
				ours: ours.Start2 - (ours.Start1 - start), theirs: theirs.Start2 - (theirs.Start1 - start),
			}
			region.oursCount = ours.Start2 + ours.Count2 + (end - oursEnd) - region.ours
			region.theirsCount = theirs.Start2 + theirs.Count2 + (end - theirsEnd) - region.theirs
			add(region)
		}
		// the change that ends first is passed, both where they end together
		passTheirs, passOurs := theirsEnd <= oursEnd, oursEnd <= theirsEnd
		if passTheirs {
			theirsShift += theirs.Count2 - theirs.Count1
			theirsAt += 1
		}
		if passOurs {
			oursShift += ours.Count2 - ours.Count1
			at += 1
		}
	}
	for ; at < len(oursChanges); at += 1 {
		takeOurs(oursChanges[at])
		oursShift += oursChanges[at].Count2 - oursChanges[at].Count1
	}
	for ; theirsAt < len(theirsChanges); theirsAt += 1 {
		takeTheirs(theirsChanges[theirsAt])
		theirsShift += theirsChanges[theirsAt].Count2 - theirsChanges[theirsAt].Count1
	}
	return regions
}

// How line i of a text ends, for the markers' line ends: 1 in CRLF, 0 in LF alone, -1 where it cannot be told (an
// empty text, or one line with no end). A last line with no end is read by the line before it.
func gitMergeLineCrlf(lines [][]byte, i int) int {
	crlf := func(line []byte) int {
		if 1 < len(line) && line[len(line)-2] == '\r' {
			return 1
		}
		return 0
	}
	switch {
	case len(lines) == 0:
		return -1
	case i < len(lines)-1:
		return crlf(lines[i])
	case 0 < len(lines[i]) && lines[i][len(lines[i])-1] == '\n':
		return crlf(lines[i])
	case i == 0:
		return -1
	}
	return crlf(lines[i-1])
}

// Assembles the merged text from the regions: see the file header's text row.
func gitMergeAssemble(regions []*gitMergeRegion, baseLines [][]byte, oursLines [][]byte, theirsLines [][]byte, args *gitMergeTextArgs) *gitMergeTextResult {
	out := bytes.Buffer{}
	result := &gitMergeTextResult{}
	lineCount := 0
	write := func(lines [][]byte, eol string) {
		for _, line := range lines {
			out.Write(line)
			lineCount += 1
		}
		if eol != "" && 0 < len(lines) {
			if last := lines[len(lines)-1]; len(last) == 0 || last[len(last)-1] != '\n' {
				out.WriteString(eol)
			}
		}
	}
	marker := func(c string, label string, eol string) {
		out.WriteString(strings.Repeat(c, args.MarkerLength))
		if label != "" {
			out.WriteString(" " + label)
		}
		out.WriteString(eol)
		lineCount += 1
	}
	texts := func(lines [][]byte) []string {
		held := make([]string, len(lines))
		for i, line := range lines {
			held[i] = string(line)
		}
		return held
	}
	at := 0
	for _, region := range regions {
		switch region.kind {
		case gitMergeRegionOurs:
			write(oursLines[at:region.ours+region.oursCount], "")
		case gitMergeRegionTheirs:
			write(oursLines[at:region.ours], "")
			write(theirsLines[region.theirs:region.theirs+region.theirsCount], "")
		default:
			write(oursLines[at:region.ours], "")
			eol := "\n"
			oursCrlf := gitMergeLineCrlf(oursLines, max(region.ours-1, 0))
			theirsCrlf := gitMergeLineCrlf(theirsLines, max(region.theirs-1, 0))
			if oursCrlf != 0 && theirsCrlf != 0 && gitMergeLineCrlf(baseLines, 0) == 1 {
				eol = "\r\n"
			}
			ours := oursLines[region.ours : region.ours+region.oursCount]
			base := baseLines[region.base : region.base+region.baseCount]
			theirs := theirsLines[region.theirs : region.theirs+region.theirsCount]
			result.Regions = append(result.Regions, &GitMergeConflictRegion{Line: lineCount + 1, Ours: texts(ours), Base: texts(base), Theirs: texts(theirs)})
			marker("<", args.OursLabel, eol)
			write(ours, eol)
			marker("|", args.BaseLabel, eol)
			write(base, eol)
			marker("=", "", eol)
			write(theirs, eol)
			marker(">", args.TheirsLabel, eol)
		}
		at = region.ours + region.oursCount
	}
	write(oursLines[at:], "")
	result.Content = out.Bytes()
	return result
}
