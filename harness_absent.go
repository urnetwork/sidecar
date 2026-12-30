//go:build !ios_extension && !sidecar_http

// What to do about a name that isn't there (DESIGN-COMPUTE §33.8). A model that wanted to move a file into a repository that
// nobody has made was told "Not a directory", tried twelve more ways, and left the rest of what was asked undone.
//
//	repository  a change in one that isn't there: that nothing was changed and the files are where they were. Where the
//	            person's words have its name or ask for a new one, that only they make one, by which command, once the rest is done. Where one that
//	            there is has nearly that name, which it is, and else which there are: a name that the model made up is nothing
//	            to ask the person for. The second time it is only refused as before
//	file        one that a command didn't find: the files of that name that there are, the nearest first, else what the
//	            folder on its way holds. What the run itself moved or deleted is told by that (harness_run_memory.go)
//	nothing     a script that was to change something of the person's and saved nothing says so

package sidecar

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The reason of urbash for a repository that isn't there.
var harnessNoRepositoryPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^there is no repository "([^"]+)"`) })

// What a script couldn't change, before the lines that say what it did.
func (self *harnessShellNoter) withAbsent(lines []string) []string {
	repo, moved, isTried := "", []string{}, false
	for _, one := range self.seen.failed {
		if one.reason == "File exists" || self.memory.isHeldDeletion(one.names[0]) {
			continue
		}
		isTried = isTried || slices.ContainsFunc(one.names, isEvsPlaceText)
		found := harnessNoRepositoryPattern().FindStringSubmatch(one.reason)
		if found == nil {
			continue
		}
		repo = cmp.Or(repo, found[1])
		if one.command == "mv" && len(one.names) == 2 && !slices.Contains(moved, one.names[0]) {
			moved = append(moved, one.names[0])
		}
	}
	isSaid := slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "Nothing") })
	switch {
	case len(moved) == 1:
		lines = append(lines, "Nothing was moved: "+HarnessSanitizeLine(moved[0])+" is where it was, and can be changed there")
	case len(moved) != 0:
		lines = append(lines, "Nothing was moved: "+harnessNoteNames(moved, self.seen.settings.HarnessNoteSettings)+" are where they were, and can be changed there")
	case isTried && !isSaid && len(self.seen.saves) == 0 && slices.ContainsFunc(self.seen.asks.asked, func(change *HarnessScriptChange) bool { return change.Err == nil }):
		lines = append(lines, "Nothing under "+evsPlaceRoot+" was changed")
	}
	if repo == "" {
		return lines
	}
	if turn := self.memory.toldAt("no repository\x00" + repo); turn != 0 {
		return append(lines, "It is refused as at turn "+strconv.Itoa(turn)+", for the same reason")
	}
	return append(lines, self.missingRepository(repo))
}

// A person's words that ask for a new repository without its name.
var harnessNewRepositoryPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:new|another|separate|own) (?:\w+ ){0,2}repo(?:sitory)?(?:\s*(?:[.!?;]|$)|,?\s+(?:for|to|where|and|that|which|so|in|on|of|from|about)\b)`)
})

// What to do about a repository that isn't there, by those that there are and by the person's words.
func (self *harnessShellNoter) missingRepository(name string) string {
	repos, asked := []string{}, ""
	repoIds, _ := self.look.repos(self.places)
	for _, repoId := range repoIds {
		repos = append(repos, self.places.Path(repoId, ""))
	}
	if agent := self.look.guard.call.agent; agent != nil {
		asked = agent.personWords()
	}
	isAsked := harnessNamesPart(strings.ToLower(asked), []string{strings.ToLower(name)}, 0, true) || harnessSaysWords(asked, name) || harnessNewRepositoryPattern().MatchString(asked)
	shown, near := HarnessSanitizeLine(path.Join(evsPlaceRoot, name)), slices.DeleteFunc(slices.Clone(repos), func(repo string) bool {
		return !harnessIsNearName(name, strings.TrimPrefix(repo, evsPlaceRoot+"/"))
	})
	settings := self.seen.settings.HarnessNoteSettings
	switch {
	case len(near) == 1:
		return "There is " + harnessNoteNames(near, settings) + ", and no " + shown + ": do it there, if that is the one that is meant"
	case len(near) != 0:
		return "There are " + harnessNoteNames(near, settings) + ", and no " + shown + ": do it in the one that is meant"
	case len(repos) != 0 && !isAsked:
		return "Your person named no repository \"" + HarnessSanitizeLine(name) + "\", and only they make one. Use one that there is: " + harnessNoteNames(repos, settings)
	}
	return "A new repository is made by your person alone. Do all the rest of what they asked now. Then ask them in your last message to run: ur repo create " +
		harnessNoteWord(HarnessSanitizeLine(name))
}

// Whether two names are one but for capitals, what joins their words, an ending or a slip of a letter or two. Another number is
// another name.
func harnessIsNearName(a string, b string) bool {
	plain := func(name string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune("-_. ", r) {
				return -1
			}
			return r
		}, harnessNearFold(name))
	}
	a, b = plain(a), plain(b)
	length := min(utf8.RuneCountInString(a), utf8.RuneCountInString(b))
	if a == b || harnessSameStem(a, b) {
		return true
	}
	return 4 <= length && !strings.ContainsFunc(a+b, unicode.IsDigit) && harnessCommandDistance(a, b) <= max(1, min(2, length/4))
}

// The name that a message says isn't there, "" for a message on something else and for one on a file that was to be made.
func harnessAbsentWord(line string) string {
	text, ok := strings.CutSuffix(strings.TrimRight(line, "\r\n"), ": No such file or directory")
	if !ok {
		return ""
	}
	for _, made := range []string{" create ", "cannot move ", "cannot touch ", "failed to ", "target "} {
		if strings.Contains(text, made) {
			return ""
		}
	}
	if quoted, ok := strings.CutSuffix(text, "'"); ok {
		return quoted[strings.LastIndexByte(quoted, '\'')+1:]
	}
	word := text[strings.LastIndex(text, ": ")+1:]
	return strings.TrimPrefix(strings.TrimSpace(word), "can't read ")
}

// Where the files are that commands didn't find.
func (self *harnessShellNoter) absentNames(ctx context.Context) []string {
	settings, words := self.seen.settings, []string{}
	for line := range strings.Lines(self.stderr) {
		word := path.Clean(strings.TrimSpace(harnessAbsentWord(line)))
		isToBeMade := slices.ContainsFunc(self.seen.failed, func(one *harnessShellFailed) bool { return slices.Contains(one.names, word) })
		if word == "." || word == "/" || isToBeMade || strings.ContainsAny(word, "*?[") || slices.Contains(words, word) ||
			len(self.memory.goneTexts(1, func(name string) bool { return harnessIsPathOf(strings.TrimPrefix(word, "../"), name) })) != 0 {
			continue
		}
		if len(words) < settings.GoneCount && !self.memory.isTold("absent\x00"+word) {
			words = append(words, word)
		}
	}
	if len(words) == 0 {
		return []string{}
	}
	names := []string{}
	for _, repoId := range self.places.readableIds() {
		found, _ := self.look.allNames(ctx, self.places, harnessShellPlace{repoId: repoId}, settings.InsideCount-len(names))
		names = append(names, found...)
		if settings.InsideCount <= len(names) || ctx.Err() != nil {
			break
		}
	}
	lines := []string{}
	for _, word := range words {
		same := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return path.Base(name) != path.Base(word) })
		slices.SortStableFunc(same, func(a string, b string) int { return cmp.Compare(harnessSameEnd(b, word), harnessSameEnd(a, word)) })
		said := ""
		if len(same) != 0 {
			said = "There " + map[bool]string{true: "is ", false: "are "}[len(same) == 1] + harnessPlainNames(same[:min(len(same), settings.GoneCount)])
			if more := len(same) - settings.GoneCount; 0 < more {
				said += ", and " + strconv.Itoa(more) + " more of that name"
			}
		} else if said = self.nearestFolder(ctx, word); said == "" {
			continue
		}
		lines = append(lines, HarnessSanitizeLine(word)+" isn't there. "+HarnessSanitizeLine(said))
	}
	return lines
}

// How many names two paths end with that are the same.
func harnessSameEnd(a string, b string) int {
	count := 0
	for a != b && a != "." && a != "/" && b != "." && b != "/" && path.Base(a) == path.Base(b) {
		a, b, count = path.Dir(a), path.Dir(b), count+1
	}
	return count
}

// What the nearest folder on the way to a whole name holds, "" for a name that isn't one of /evs and where that isn't known.
func (self *harnessShellNoter) nearestFolder(ctx context.Context, name string) string {
	if !isEvsPlaceText(name) || !strings.HasPrefix(name, "/") {
		return ""
	}
	for folder := path.Dir(name); folder != "/" && folder != evsPlaceRoot; folder = path.Dir(folder) {
		place, err := self.places.Place("", folder)
		if err != nil {
			continue
		}
		names := self.namesIn(ctx, harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: place.Path})
		if names == nil {
			return ""
		}
		if len(names) != 0 {
			return folder + " holds " + harnessHolds(names) + ": " + harnessNoteNames(names, self.seen.settings.HarnessNoteSettings)
		}
	}
	repos := []string{}
	for _, repoId := range self.places.readableIds() {
		repos = append(repos, self.places.Repo(repoId))
	}
	if len(repos) == 0 {
		return ""
	}
	return evsPlaceRoot + " holds " + harnessCounted(len(repos), "repository", "repositories") + ": " + harnessNoteNames(repos, self.seen.settings.HarnessNoteSettings)
}
