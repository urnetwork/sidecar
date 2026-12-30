//go:build !ios_extension && !sidecar_http

// What the older versions of a file say, as text (DESIGN-COMPUTE §31.5; CO-267): `ur evs history` lists what each version
// changed, and a script that reads a file is told once in a run of the newest version that only took lines out, since
// nothing in the file says so.
//
//	/evs/shed/list.md has 3 versions, the newest first:
//	3  2026-11-12T18:20:07Z  1 line changed
//	     - - ladder from Orin
//	     + - ladder from Wren
//	2  2026-11-02T09:02:41Z  6 lines taken out
//	     - Spare lamps:
//	     - - two, in the locker
//	     and 4 more lines
//	1  2026-10-30T09:02:40Z  new, 9 lines
//	one of them whole: ur evs read /evs/shed/list.md --version 2
//
// Which lines are shown goes by the versions alone, never by what the person asked. The texts come from a caller that may
// show them, each checked whole for what the person hid.

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// One version of a file.
type harnessFileVersion struct {
	version uint64
	time    string
	removed bool
	// Nil where it isn't looked at: large, away, or not to be shown as the run stands.
	text *string
	// The run wrote it itself.
	isOwn bool
}

// Whether two versions after each other can be compared.
func (self *harnessFileVersion) follows(before *harnessFileVersion) bool {
	return !self.removed && !before.removed && self.text != nil && before.text != nil && utf8.ValidString(*self.text) && utf8.ValidString(*before.text)
}

// All versions of a file, the newest first, and how many older ones aren't among them.
func harnessHistoryText(name string, versions []*harnessFileVersion, olderCount int, settings *HarnessNoteSettings) string {
	if len(versions) == 0 {
		return ""
	}
	name = HarnessSanitizeLine(name)
	if len(versions) == 1 && olderCount == 0 {
		return fmt.Sprintf("%s has 1 version, %d of %s. No older one is kept", name, versions[0].version, versions[0].time)
	}
	lines := []string{fmt.Sprintf("%s has %s, the newest first:", name, harnessCounted(len(versions)+olderCount, "version", "versions"))}
	for i, version := range versions {
		what, shown := "", []string{}
		switch {
		case version.removed:
			what = "deleted"
		case i == len(versions)-1 && olderCount == 0 || i < len(versions)-1 && versions[i+1].removed:
			if what = "new"; version.text != nil {
				what += ", " + harnessCountedLines(*version.text)
			}
		case i < len(versions)-1 && version.follows(versions[i+1]):
			what, shown = harnessVersionWords(*versions[i+1].text, *version.text, settings)
		}
		lines = append(lines, strings.TrimRight(fmt.Sprintf("%d  %s  %s", version.version, version.time, what), " "))
		lines = append(lines, shown...)
	}
	if 0 < olderCount {
		lines = append(lines, "and "+harnessCounted(olderCount, "older one", "older ones"))
	}
	for _, version := range versions[1:] {
		if !version.removed {
			lines = append(lines, fmt.Sprintf("one of them whole: ur evs read %s --version %d", harnessNoteWord(name), version.version))
			break
		}
	}
	return strings.Join(lines, "\n")
}

// What a version changed of the one before it, with its first lines.
func harnessVersionWords(before string, after string, settings *HarnessNoteSettings) (what string, lines []string) {
	if before == after {
		return "the same text", nil
	}
	compared := harnessCompare(before, after)
	if len(compared.pairs) == 0 {
		return "only blank lines changed", nil
	}
	for i, pair := range compared.pairs {
		if i == harnessVersionLineCount {
			lines = append(lines, "     and "+harnessCounted(len(compared.pairs)-i, "more line", "more lines"))
			break
		}
		from := 0
		if pair.before != -1 && pair.after != -1 {
			from = harnessSameStart(compared.beforeLines[pair.before], compared.afterLines[pair.after])
		}
		if pair.before != -1 {
			lines = append(lines, "     - "+harnessNoteLine(strings.TrimSuffix(string(compared.beforeLines[pair.before]), "\n"), from, settings))
		}
		if pair.after != -1 {
			lines = append(lines, "     + "+harnessNoteLine(strings.TrimSuffix(string(compared.afterLines[pair.after]), "\n"), from, settings))
		}
	}
	return compared.counted(), lines
}

// How many changed lines each version of a history shows.
const harnessVersionLineCount = 2

// What to say of the older versions of a file that was read, the read one first: which version took lines out that aren't in
// it any more, or that there are older ones, "" for nothing.
func harnessOlderText(name string, versions []*harnessFileVersion, settings *HarnessNoteSettings) string {
	newest := versions[0]
	if newest.version < 2 {
		return ""
	}
	standing, isAll, isSame := map[string]bool{}, uint64(len(versions)) == newest.version, true
	if newest.text != nil {
		for _, line := range harnessTextLines(*newest.text) {
			standing[strings.TrimSpace(line)] = true
		}
	}
	history := "ur evs history " + harnessNoteWord(HarnessSanitizeLine(name))
	first := harnessVersionText(name, newest)
	for i, before := range versions[1:] {
		version := versions[i]
		if version.isOwn {
			// its own drafts are no news to it
			continue
		}
		if !version.follows(before) {
			isAll = false
			continue
		}
		isSame = isSame && *version.text == *before.text
		compared, gone := harnessCompare(*before.text, *version.text), []string{}
		for _, pair := range compared.pairs {
			if pair.after != -1 {
				continue
			}
			if line := strings.TrimSpace(string(compared.beforeLines[pair.before])); !standing[line] {
				gone = append(gone, line)
			}
		}
		if len(gone) == 0 {
			continue
		}
		which := "Version " + strconv.FormatUint(version.version, 10)
		if i == 0 {
			which = "It"
		}
		line := strconv.Quote(harnessNoteLine(gone[0], 0, settings))
		if 1 < len(gone) {
			line = "from " + line + " on"
		}
		return fmt.Sprintf("%s. %s took out %s, %s. What each version changed: %s", first, which, harnessCounted(len(gone), "line", "lines"), line, history)
	}
	if newest.isOwn || isAll && isSame {
		return ""
	}
	return fmt.Sprintf("%s, and %s kept: %s", first, harnessOlderAre(newest.version-1), history)
}

// A file at one version: /evs/shed/list.md, 31 lines, version 5 of 2026-11-12.
func harnessVersionText(name string, version *harnessFileVersion) string {
	text := HarnessSanitizeLine(name)
	if version.text != nil {
		text += ", " + harnessCountedLines(*version.text)
	}
	text += ", version " + strconv.FormatUint(version.version, 10)
	if version.time != "" {
		day, _, _ := strings.Cut(version.time, "T")
		text += " of " + day
	}
	return text
}

func harnessOlderAre(count uint64) string {
	if count == 1 {
		return "an older one is"
	}
	return strconv.FormatUint(count, 10) + " older ones are"
}
