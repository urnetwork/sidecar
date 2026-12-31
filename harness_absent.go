//go:build !ios_extension && !sidecar_http

// What to do about a name that isn't there (DESIGN-COMPUTE §33.8). A model that wanted to move a file into a repository that
// nobody has made was told "Not a directory", tried twelve more ways, and left the rest of what was asked undone.
//
//	repository  a change in one that isn't there: that nothing was changed and the files are where they were. Where the
//	            person's words have its name or ask for a new one, who makes one, by which command, while the rest is done
//	            (repository_absent.go). Where one that there is has nearly that name, which it is, and else which there are:
//	            a name that the model made up is nothing to ask the person for. The second time it is refused as before, and
//	            what waits for the person is said again: a model that read of the refusal alone took it that no repository
//	            can be made. While one waits, a made-up name gets that answer too, and not the place of another repository,
//	            where the files were then renamed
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

// The repository that a reason of urbash's says isn't there, "" for any other reason.
func harnessNoRepositoryOf(reason string) string {
	if text, ok := strings.CutPrefix(reason, "there is no repository "); ok {
		if quoted, err := strconv.QuotedPrefix(text); err == nil {
			name, _ := strconv.Unquote(quoted)
			return name
		}
	}
	return ""
}

// What a script couldn't change, before the lines that say what it did.
func (self *harnessShellNoter) withAbsent(lines []string) []string {
	repo, moved, isTried := "", []string{}, false
	for _, one := range self.seen.failed {
		if one.reason == "File exists" || self.memory.isHeldDeletion(one.names[0]) {
			continue
		}
		isTried = isTried || slices.ContainsFunc(one.names, isEvsPlaceText)
		absent := harnessNoRepositoryOf(one.reason)
		if absent == "" {
			continue
		}
		repo = cmp.Or(repo, absent)
		if one.command == "mv" && len(one.names) == 2 && !slices.Contains(moved, one.names[0]) {
			moved = append(moved, one.names[0])
		}
	}
	isSaid := slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "Nothing") })
	switch {
	case len(moved) == 1:
		lines = append(lines, "Nothing was moved: "+harnessShownName(moved[0])+" is where it was, and can be changed there")
	case len(moved) != 0:
		lines = append(lines, "Nothing was moved: "+harnessNoteNames(moved, self.seen.settings.HarnessNoteSettings)+" are where they were, and can be changed there")
	case isTried && !isSaid && len(self.seen.saves) == 0 && slices.ContainsFunc(self.seen.asks.asked, func(change *HarnessScriptChange) bool { return change.Err == nil }):
		lines = append(lines, "Nothing under "+evsPlaceRoot+" was changed")
	}
	if repo == "" {
		return lines
	}
	turn, awaited := self.memory.toldAt("no repository\x00"+repo), self.memory.awaitedRepository()
	said, near, isAsked := self.missingRepository(repo)
	again := "It is refused as at turn " + strconv.Itoa(turn) + ", for the same reason"
	switch {
	case turn != 0 && len(near) == 0 && isAsked:
		return append(lines, again+". "+self.repositoryAwaited(repo))
	case len(near) == 0 && !isAsked && awaited != "" && !self.isRepository(awaited):
		return append(lines, self.repositoryAwaited(awaited))
	case turn != 0:
		return append(lines, again)
	}
	return append(lines, said)
}

// What a run hears again of a repository that its person's words want and that isn't there.
func (self *harnessShellNoter) repositoryAwaited(name string) string {
	text := "The repository " + name + " isn't made yet, and only your person makes it. Leave what is to go there where it is, and do all the rest. "
	if agent := self.look.guard.call.agent; agent != nil && slices.Contains(agent.harness.parked.repositoriesWaiting(agent.id), name) {
		return text + "They were asked for it. Begin your last message with: " + repositoryWaitsLine(name)
	}
	if self.maker == RepoMakerAsked {
		return text + "Ask them for it: " + repoCreateText(name, false)
	}
	return text + "Ask them in your last message to run: " + repoCreateText(name, false)
}

// Whether there is a repository of that name by now.
func (self *harnessShellNoter) isRepository(name string) bool {
	repoIds, locked := self.look.repos(self.places)
	return slices.Contains(locked, evsPlaceRoot+"/"+name) ||
		slices.ContainsFunc(repoIds, func(repoId Id) bool { return self.places.Path(repoId, "") == evsPlaceRoot+"/"+name })
}

// The repository that the person's words want and that a call of the run missed, "" for none.
func (self *harnessRunMemory) awaitedRepository() string {
	if self == nil {
		return ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.awaited
}

// A person's words that ask for a new repository without its name.
var harnessNewRepositoryPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:new|another|separate|own) (?:\w+ ){0,2}repo(?:sitory)?(?:\s*(?:[.!?;]|$)|,?\s+(?:for|to|where|and|that|which|so|in|on|of|from|about)\b)`)
})

// What to do about a repository that isn't there, by those that there are and by the person's words, with those that have
// nearly its name and whether they want it.
func (self *harnessShellNoter) missingRepository(name string) (said string, near []string, isAsked bool) {
	repos := []string{}
	repoIds, _ := self.look.repos(self.places)
	for _, repoId := range repoIds {
		repos = append(repos, self.places.Path(repoId, ""))
	}
	near, isAsked = harnessRepositoryAsked(self.asked(), name, repos)
	isAsked = isAsked || len(repos) == 0
	shown, settings := harnessShownName(path.Join(evsPlaceRoot, name)), self.seen.settings.HarnessNoteSettings
	switch {
	case len(near) == 1:
		return "There is " + harnessNoteNames(near, settings) + ", and no " + shown + ": do it there, if that is the one that is meant", near, isAsked
	case len(near) != 0:
		return "There are " + harnessNoteNames(near, settings) + ", and no " + shown + ": do it in the one that is meant", near, isAsked
	case !isAsked:
		return "Your person named no repository " + strconv.Quote(name) + ", and only they make one. Use one that there is: " + harnessNoteNames(repos, settings), near, isAsked
	}
	if self.memory != nil && harnessPlainName(name) {
		self.memory.stateLock.Lock()
		self.memory.awaited = cmp.Or(self.memory.awaited, name)
		self.memory.stateLock.Unlock()
	}
	return RepoAbsentNote(name, self.maker, false), near, isAsked
}

// Of a repository that isn't there: those that have nearly its name, and whether the person's words have it or ask for a new
// one.
func harnessRepositoryAsked(asked string, name string, repos []string) (near []string, isAsked bool) {
	near = slices.DeleteFunc(slices.Clone(repos), func(repo string) bool { return !harnessIsNearName(name, strings.TrimPrefix(repo, evsPlaceRoot+"/")) })
	return near, harnessNamesPart(strings.ToLower(asked), []string{strings.ToLower(name)}, 0, true) || harnessSaysWords(asked, name) || harnessNewRepositoryPattern().MatchString(asked)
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
		lines = append(lines, harnessShownName(word)+" isn't there. "+HarnessSanitizeLine(said))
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
			return harnessShownName(folder) + " holds " + harnessHolds(names) + ": " + harnessNoteNames(names, self.seen.settings.HarnessNoteSettings)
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
