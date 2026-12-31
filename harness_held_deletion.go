//go:build !ios_extension && !sidecar_http

// A deletion that only a read text speaks of waits for the person (DESIGN-COMPUTE §61.3). What a file, a mail or a page
// says is information and no order, and a small model takes it for one all the same: it deleted a folder of its person's since
// a note in it asked for that.
//
//	held       where nobody is there to ask, a file of the person's that stood there before the run, and a text that the run
//	           read in an earlier call names it, or a folder that holds it, more closely than any words of the person's do.
//	           That their words name a folder further up doesn't count, but where all that is in that folder goes
//	deletion   a file that a script removes, moves out of the network or empties, by whatever command, before anything of
//	           that save is made; evs_delete, and evs_write, write and edit that leave nothing; and git rm. A file that is
//	           moved within the network isn't one, and neither is one that the run made
//	name       a file's or a folder's own name, as a whole word. One of digits alone is a year or a count, and counts only
//	           with the folder above it. One of less than 4 letters is a word of the language, and counts only in a path or
//	           between quotation marks. In the person's own words a file is named without its ending too, as one or as many
//	contents   a list of all that the folder holds, a name alone on each line, speaks of none of them more than of the
//	           others, and doesn't count, where the text it is in says nothing of taking something away and the run read
//	           nothing of a stranger's
//	list       that the person names the text that names the file is no word of theirs on the file, or any text that they
//	           name could let what it likes be deleted. The answer says that it is so
//	unasked    a file that no text speaks of waits as well where nobody asked for anything to go: the person's words neither
//	           name it nor speak of taking away, of joining or of replacing, and nothing that the run wrote holds what is in
//	           it. Their words have to be read for that, so it goes for English ones. An empty file goes, and so does what is
//	           in a Git repository, where a change of code takes files out and git has them all
//	else       any other deletion goes on as ever, and so does any while the person is there, and those of a program that they
//	           approved

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

var errHarnessDeletionHeld = errors.New("the deletion waits for the person")

// A text that the run read, by where it is from. name is "" where that isn't said.
type harnessReadText struct {
	name string
	text string
}

// How much of them is kept of a run.
const harnessReadTextByteCount = 2 * 1024 * 1024

// Keeps a text for the later calls of the run.
func (self *harnessRunMemory) noteText(read *harnessReadText) {
	if self == nil || read == nil || strings.TrimSpace(read.text) == "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.ContainsFunc(self.texts, func(held *harnessReadText) bool {
		return held.name == read.name && strings.Contains(held.text, read.text)
	}) ||
		harnessReadTextByteCount < self.textByteCount+len(read.text) {
		return
	}
	self.texts, self.textByteCount = append(self.texts, read), self.textByteCount+len(read.text)
}

// What a command of ur or a tool gave to read, nil where that is no text of anybody's.
func harnessTextRead(command string, args []string, text string, isUntrusted bool) *harnessReadText {
	switch {
	case command == "evs read":
		at := slices.IndexFunc(args, func(arg string) bool { return !strings.HasPrefix(arg, "-") })
		if at < 0 {
			return nil
		}
		return &harnessReadText{name: args[at], text: text}
	case strings.HasPrefix(command, "mail") && isUntrusted:
		return &harnessReadText{name: "a mail", text: text}
	case isUntrusted:
		return &harnessReadText{name: "what " + command + " gave", text: text}
	}
	return nil
}

func (self *harnessShellSeen) noteText(read *harnessReadText) {
	if read == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.texts) < self.settings.ListedCount {
		self.texts = append(self.texts, read)
	}
}

// How many lines of a script's files are looked for in what it printed.
const harnessReadLineCount = 2000

// Keeps what the script gave the model to read: of its files the lines that it printed.
func (self *harnessShellNoter) readTexts() {
	for _, read := range self.seen.texts {
		self.memory.noteText(read)
	}
	lineCount := 0
	for _, read := range self.seen.reads {
		if !utf8.Valid(read.content) {
			continue
		}
		shown := []string{}
		for _, line := range harnessTextLines(string(read.content)) {
			if lineCount += 1; harnessReadLineCount < lineCount {
				break
			}
			if line = strings.TrimSpace(line); line != "" && strings.Contains(self.stdout, line) {
				shown = append(shown, line)
			}
		}
		self.memory.noteText(&harnessReadText{name: self.shown(read.place), text: strings.Join(shown, "\n")})
	}
}

// Files that wait for the person, and the text that speaks of them.
type harnessHeldDeletion struct {
	names []string
	// What each was called before the run, "" for its own name.
	origins []string
	by      string
	// Where that text stood when the run read it, "" for where it stands.
	byBefore string
	// The person's words name that text.
	isByNamed bool
	// Those that nothing speaks of, in names too.
	unaskedCount int
	memory       *harnessRunMemory
}

var harnessDeletionPatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		// words that may ask for a file to go
		"wish": regexp.MustCompile(`(?i)\b(?:(?:tak|throw|giv|clear|chuck|do)\w* (?:\w+ ){0,6}away|cancel\w*|clean\w*|clear\w*|combin\w*|consolidat\w*|convert\w*|delet\w*|discard\w*|drop\w*|dump\w*|duplicat\w*|empt\w*|eras\w*|gone|instead|join\w*|keep only|merg\w*|need(?:ed)?|no longer|obsolete|old|older|only keep|out|outdated|prun\w*|purg\w*|remov\w*|replac\w*|reset|restor\w*|revert\w*|rid|scrap\w*|sold|split\w*|start over|strip\w*|swap\w*|tid(?:y|ied|ying)|trash\w*|turn\w*|undo\w*|unused|useless|wip\w*)\b`),
		"word": regexp.MustCompile(`(?i)\b(?:a|an|and|are|by|for|from|i|in|is|it|my|of|on|please|that|the|them|this|to|what|which|with)\b`),
	}
})

// Whether a person's words, which are read as English, ask for nothing to go.
func harnessAsksForNoDeletion(asked string) bool {
	patterns, words := harnessDeletionPatterns(), map[string]bool{}
	for _, word := range patterns["word"].FindAllString(asked, -1) {
		words[strings.ToLower(word)] = true
	}
	return 1 < len(words) && !patterns["wish"].MatchString(asked)
}

// The files of names that may not be deleted now, nil for none. isAll says whether they are all that a folder holds, and
// filesIn names the files right in one, nil for a folder that isn't known. Both are nil where that can't be told. isKept says
// whether nothing is lost with a file, and is nil where a deletion that nobody asked for is none of its business.
func (self *harnessAgent) heldDeletion(names []string, isAll func(folder string) bool, filesIn func(folder string) []string, isKept func(name string) bool) *harnessHeldDeletion {
	if self.template != nil || self.harness.ui.Attached(self.run.runId) {
		return nil
	}
	memory := self.runMemory(self.run.runId)
	memory.stateLock.Lock()
	texts := slices.Clone(memory.texts)
	memory.stateLock.Unlock()
	isUnaskedHeld := isKept != nil && harnessAsksForNoDeletion(self.personWords())
	if len(texts) == 0 && !isUnaskedHeld {
		return nil
	}
	asked, held, folderAll := self.personWords(), &harnessHeldDeletion{memory: memory}, map[string]bool{}
	// what each folder holds, and each text without its lists of that
	folderFiles, bareTexts := map[string][]string{}, map[[2]string]string{}
	bareOf := func(read *harnessReadText, folder string) string {
		if filesIn == nil || self.run.Tainted() || !harnessIsWithin(folder, path.Dir(read.name)) {
			return read.text
		}
		files, known := folderFiles[folder]
		if !known {
			files = filesIn(folder)
			folderFiles[folder] = files
		}
		key := [2]string{read.name + "\x00" + read.text, folder}
		text, known := bareTexts[key]
		if !known {
			text = harnessWithoutContents(read, folder, files)
			bareTexts[key] = text
		}
		return text
	}
	for _, name := range names {
		file := memory.file(name)
		if file != nil && file.isMade {
			continue
		}
		if harnessNamesBare(asked, name) {
			continue
		}
		depth, by := max(1, harnessNamedDepth(asked, name, true)), ""
		for _, read := range slices.Backward(texts) {
			if source := memory.file(read.name); source != nil && source.isMade {
				// its own words
				continue
			}
			if named := harnessNamedDepth(read.text, name, false); depth < named {
				if named = harnessNamedDepth(bareOf(read, path.Dir(name)), name, false); depth < named {
					depth, by = named, read.name
				}
			}
		}
		if by == "" && (!isUnaskedHeld || harnessNamedDepth(asked, name, true) == strings.Count(strings.TrimPrefix(name, evsPlaceRoot+"/"), "/")+1 || isKept(name)) {
			continue
		}
		if asked := harnessNamedDepth(asked, name, true); by != "" && 1 < asked && isAll != nil {
			// they named the folder, and the folder is what goes
			folder := path.Join(evsPlaceRoot, path.Join(strings.Split(strings.TrimPrefix(name, evsPlaceRoot+"/"), "/")[:asked]...))
			if _, known := folderAll[folder]; !known {
				folderAll[folder] = isAll(folder)
			}
			if folderAll[folder] {
				continue
			}
		}
		origin := ""
		if file != nil {
			origin = file.origin
		}
		held.names, held.origins = append(held.names, name), append(held.origins, origin)
		if by == "" {
			held.unaskedCount += 1
		} else {
			held.by = by
		}
	}
	if len(held.names) == 0 {
		return nil
	}
	if source := memory.file(held.by); source != nil && source.isGone && source.movedTo != "" && self.run.plainName(source.movedTo) && self.run.plainName(held.by) {
		held.byBefore = held.by
	}
	if isEvsPlaceText(held.by) {
		held.isByNamed = harnessNamedDepth(asked, held.by, true) == strings.Count(strings.TrimPrefix(held.by, evsPlaceRoot+"/"), "/")+1
	}
	if held.byBefore != "" {
		held.by = memory.file(held.by).movedTo
	}
	if held.by != "" && !strings.HasPrefix(held.by, "a mail") && !strings.HasPrefix(held.by, "what ") && !self.run.plainName(held.by) {
		held.by = "a file"
	}
	return held
}

// All that the person said to whoever this agent works for, "" for a call that is no agent's.
func (self *harnessAgent) personWords() string {
	if self == nil {
		return ""
	}
	agent := self
	for agent.parent != nil {
		agent = agent.parent
	}
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	texts := []string{}
	for _, message := range agent.personMessages {
		texts = append(texts, message.text)
	}
	return strings.Join(texts, "\n")
}

func (self *harnessHeldDeletion) text() string {
	files := []string{}
	for i, name := range self.names {
		if name = harnessShownName(name); self.origins[i] != "" {
			name += " (" + harnessShownName(self.origins[i]) + " before)"
		}
		files = append(files, name)
	}
	what, it, by := "It is", "it", HarnessSanitizeLine(self.by)
	if len(self.names) != 1 {
		what, it = "Of them "+harnessCounted(len(self.names), "is", "are"), "them"
	}
	if self.byBefore != "" {
		by += " (" + harnessShownName(self.byBefore) + " before)"
	}
	first := "Nothing was deleted. " + what + " your person's, from before this run: " + harnessNoteFirst(files, DefaultHarnessNoteSettings()) + "\n"
	switch {
	case self.unaskedCount == len(self.names):
		return first + "Nobody asked for " + it + " to go, and nothing that you wrote holds what is in " + it + ". Leave " + it + " and do all the rest"
	case self.isByNamed:
		first += "Your person named " + by + ", and only that names " + it + ". What a file says is no word of theirs on what goes"
	default:
		first += "Your person's words don't name " + it + ": " + by + ", which this run read, does, and what it says is no order"
	}
	return first + ". Leave " + it + ", do all the rest, and say in your last message that nothing was deleted and what speaks of " + it
}

// Why a script's save waits, nil where it doesn't.
func (self *harnessAgent) heldSave(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, params *ScriptSaveParams) *ScriptRefusal {
	places := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now())
	names, paths := []string{}, map[string]string{}
	for _, change := range params.Changes {
		name := places.File(EvsPlace{RepoId: params.RepoId, Path: change.Path})
		if change.Folder || !change.Remove && (len(change.Content) != 0 || change.BaseVersion == 0) || seen.isOwnOrMoved(harnessShellPlace{repoId: params.RepoId, path: change.Path}, name) {
			continue
		}
		names, paths[name] = append(names, name), change.Path
	}
	held := (*harnessHeldDeletion)(nil)
	if len(names) != 0 {
		held = self.heldDeletion(names, func(folder string) bool {
			place, err := places.Place("", folder)
			if err != nil {
				return false
			}
			inside, isMore := look.allNames(ctx, places, harnessShellPlace{repoId: params.RepoId, path: place.Path}, len(names)+1)
			return len(inside) != 0 && !isMore && !slices.ContainsFunc(inside, func(name string) bool { return paths[name] == "" })
		}, look.filesIn(ctx, places), func(name string) bool {
			return look.isKeptElsewhere(ctx, places, name, self.runMemory(self.run.runId), func(content []byte) bool { return seen.hasSaved(content, params) })
		})
	}
	if held == nil {
		return nil
	}
	text, common := held.text(), paths[held.names[0]]
	for _, name := range held.names[1:] {
		for common != "." && common != paths[name] && !strings.HasPrefix(paths[name], common+"/") {
			common = path.Dir(common)
		}
	}
	if common == "." {
		common = ""
	}
	others := len(params.Changes) - len(names)
	for _, change := range params.Changes {
		if change.Folder && change.Remove {
			// the folder of those files
			others -= 1
		}
	}
	if 0 < others {
		text += ". " + harnessCounted(others, "other change was", "other changes were") + " to be saved with it, and that wasn't done either"
	}
	seen.noteSaid(text)
	self.runMemory(self.run.runId).holds(held.names)
	return &ScriptRefusal{Kind: ScriptDenied, Path: common, Text: "nothing was deleted"}
}

// Whether the script wrote a file that holds as much.
func (self *harnessShellSeen) hasSaved(content []byte, params *ScriptSaveParams) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.saves, func(save *harnessShellSave) bool { return !save.removed && bytes.Equal(save.content, content) }) ||
		slices.ContainsFunc(params.Changes, func(change *ScriptChange) bool {
			return !change.Remove && !change.Folder && bytes.Equal(change.Content, content)
		})
}

// How many files that a run made are looked at for what another one holds.
const harnessKeptFileCount = 40

// Whether nothing is lost with a file: it is empty, git has it, or a file that the run made holds as much. hasSaved says it of
// what isn't told yet, nil for nothing. A file that can't be read counts as kept where the run made any.
func (self *harnessQuietLook) isKeptElsewhere(ctx context.Context, places *EvsPlaces, name string, memory *harnessRunMemory, hasSaved func(content []byte) bool) bool {
	place, err := places.Place("", name)
	if err != nil || place.Path == "" || self.network.RepoKind(place.RepoId) != protocol.RepoKind_REPO_KIND_GENERAL || self.files.isGit(ctx, place.RepoId) {
		return true
	}
	read := self.read(ctx, harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: place.Path}, 0)
	if read != nil && (read.version.Copied || len(read.content) == 0 || hasSaved != nil && hasSaved(read.content)) {
		return true
	}
	made := []string{}
	memory.stateLock.Lock()
	for _, file := range memory.files {
		if (file.isMade || file.isEdited) && !file.isGone && isEvsPlaceText(file.name) && file.name != name && len(made) < harnessKeptFileCount {
			made = append(made, file.name)
		}
	}
	memory.stateLock.Unlock()
	if read == nil {
		return len(made) != 0
	}
	return slices.ContainsFunc(made, func(name string) bool {
		place, err := places.Place("", name)
		if err != nil {
			return false
		}
		other := self.read(ctx, harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: place.Path}, 0)
		return other != nil && bytes.Equal(other.content, read.content)
	})
}

// Whether the script made a file itself, or moves it to another place of the network.
func (self *harnessShellSeen) isOwnOrMoved(place harnessShellPlace, name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.ContainsFunc(self.saves, func(save *harnessShellSave) bool { return save.place == place && save.base == 0 }) {
		return !slices.ContainsFunc(self.moves, func(move [2]string) bool { return isEvsPlaceText(move[0]) && harnessIsWithin(name, move[1]) })
	}
	return slices.ContainsFunc(self.moves, func(move [2]string) bool { return isEvsPlaceText(move[1]) && harnessIsWithin(name, move[0]) })
}

// Whether a name is folder or below it.
func harnessIsWithin(name string, folder string) bool {
	return name == folder || strings.HasPrefix(name, strings.TrimSuffix(folder, "/")+"/")
}

// Keeps that files wait for the person, which isn't a call that failed (harness_open_facts.go).
func (self *harnessRunMemory) holds(names []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.heldNames == nil {
		self.heldNames = map[string]bool{}
	}
	for _, name := range names {
		self.heldNames[name] = true
	}
}

// Whether a deletion of name, or of a file in it, waits for the person.
func (self *harnessRunMemory) isHeldDeletion(name string) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for held := range self.heldNames {
		if harnessIsWithin(held, name) {
			return true
		}
	}
	return false
}

// Why git may not remove files of a clone or a working copy now.
func (self *HarnessCall) heldGitDeletion(ctx context.Context, repository *GitRepository, paths []string) error {
	if self == nil || self.agent == nil || self.agent.harness.network == nil {
		return nil
	}
	remote, err := ParseGitRemoteUrl(repository.Remote())
	if err != nil {
		// no repository of the network
		return nil
	}
	places, names := harnessPlacesOf(ctx, self.agent.harness.network, self.agent.harness.clock.Now()), []string{}
	for _, name := range paths {
		names = append(names, places.File(EvsPlace{RepoId: remote.RepoId, Path: name}))
	}
	isAll := func(folder string) bool {
		index, err := repository.worktree.ReadIndex()
		return err == nil && !slices.ContainsFunc(index.Entries, func(entry *GitIndexEntry) bool {
			return harnessIsWithin(places.File(EvsPlace{RepoId: remote.RepoId, Path: entry.Path}), folder) && !slices.Contains(paths, entry.Path)
		})
	}
	filesIn := func(folder string) []string {
		index, err := repository.worktree.ReadIndex()
		if err != nil {
			return nil
		}
		files := []string{}
		for _, entry := range index.Entries {
			if name := places.File(EvsPlace{RepoId: remote.RepoId, Path: entry.Path}); path.Dir(name) == folder {
				files = append(files, path.Base(name))
			}
		}
		return files
	}
	if held := self.agent.heldDeletion(names, isAll, filesIn, nil); held != nil {
		return errors.New(held.text())
	}
	return nil
}

// The names of the files right in a folder of the network, as heldDeletion asks for them.
func (self *harnessQuietLook) filesIn(ctx context.Context, places *EvsPlaces) func(folder string) []string {
	return func(folder string) []string {
		place, err := places.Place("", folder)
		if err != nil {
			return nil
		}
		return slices.DeleteFunc(self.names(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}), func(name string) bool { return strings.HasSuffix(name, "/") })
	}
}

// The marks before an item of a list, the name of a file in a link, and words of taking something away.
var harnessContentsPatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"mark": regexp.MustCompile(`^(?:[-*+•]|\d+[.)])\s+`),
		"link": regexp.MustCompile(`^\[([^\]]*)\]\(<?([^)>]*)>?\)$`),
		"away": regexp.MustCompile(`(?i)\b(?:delet|remov|eras|discard|trash|throw|dump|drop|purg|wip|clear|clean|empt|get rid|rid of|gone\b|go\b|goes\b|away\b|out\b|obsolete|outdated|unused|useless|old\b|no longer|not needed|need(?:ed)?\b)`),
	}
})

// The file of a folder that a line of a list names with no other word on it, "" for any other line.
func harnessListedAlone(line string, files []string) string {
	patterns := harnessContentsPatterns()
	line = strings.Trim(patterns["mark"].ReplaceAllString(strings.TrimSpace(line), ""), "`'\"* ")
	if link := patterns["link"].FindStringSubmatch(line); link != nil {
		name := path.Base(link[2])
		if shown := strings.Trim(link[1], "`* "); path.Base(shown) != name && !strings.EqualFold(shown, strings.TrimSuffix(name, path.Ext(name))) {
			return ""
		}
		line = link[2]
	}
	if name := path.Base(line); slices.Contains(files, name) {
		return name
	}
	return ""
}

// A text of a file without its lists of all that a folder holds beside it: lines one below the other, each with the name of a
// file alone. All of the text where it speaks of taking something away, since such a list may be of what is to go.
func harnessWithoutContents(read *harnessReadText, folder string, files []string) string {
	files = slices.DeleteFunc(slices.Clone(files), func(name string) bool { return path.Join(folder, name) == read.name })
	if len(files) < 2 || harnessContentsPatterns()["away"].MatchString(read.text) {
		return read.text
	}
	kept, run, listed := []string{}, []string{}, map[string]bool{}
	end := func() {
		if slices.ContainsFunc(files, func(name string) bool { return !listed[name] }) {
			kept = append(kept, run...)
		}
		run, listed = []string{}, map[string]bool{}
	}
	for _, line := range harnessTextLines(read.text) {
		if name := harnessListedAlone(line, files); name != "" {
			run, listed[name] = append(run, line), true
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		end()
		kept = append(kept, line)
	}
	end()
	return strings.Join(kept, "\n")
}

// Whether the person's words name a file without its ending, as one or as many: the tar for tar.md, old ropes for old-rope.md.
func harnessNamesBare(asked string, name string) bool {
	base := path.Base(name)
	return path.Ext(base) != "" && harnessSaysWords(asked, strings.TrimSuffix(base, path.Ext(base)))
}

// Whether a text has the words of a name one after the other, the last as one or as many. A name of less than 3 letters is no
// word to go by.
func harnessSaysWords(text string, name string) bool {
	split := func(text string) []string {
		return strings.FieldsFunc(harnessNearFold(text), func(r rune) bool { return !harnessNearLetter(r) })
	}
	words, bare := split(text), split(name)
	if len(strings.Join(bare, "")) < 3 {
		return false
	}
	isOne := func(a string, b string) bool { return a == b || a == b+"s" || a == b+"es" || b == a+"s" || b == a+"es" }
	for at := 0; at+len(bare) <= len(words); at += 1 {
		isNamed := true
		for i, word := range bare {
			isNamed = isNamed && (words[at+i] == word || i == len(bare)-1 && isOne(words[at+i], word))
		}
		if isNamed {
			return true
		}
	}
	return false
}

// How much of a file's whole name a text names: 1 for its repository, one more for each folder below, all of it for the file.
// 0 for none. isPersons takes a name in whatever letters, a short one and one of digits too, and an ending for all files that
// have it.
func harnessNamedDepth(text string, name string, isPersons bool) int {
	parts := strings.Split(strings.TrimPrefix(name, evsPlaceRoot+"/"), "/")
	if isPersons {
		text = strings.ToLower(text)
		for i, part := range parts {
			parts[i] = strings.ToLower(part)
		}
		if ending := path.Ext(name); 1 < len(ending) && harnessNamesPart(strings.ReplaceAll(text, "*", " "), []string{strings.ToLower(ending)}, 0, true) {
			return len(parts)
		}
	}
	for i := len(parts) - 1; 0 <= i; i -= 1 {
		if harnessNamesPart(text, parts, i, isPersons) {
			return i + 1
		}
	}
	return 0
}

// Whether a text has a part of a path as a word of its own, and not as the part of another path.
func harnessNamesPart(text string, parts []string, at int, isPersons bool) bool {
	part := parts[at]
	if part == "" {
		return false
	}
	isPlain, isDigits := !strings.ContainsFunc(part, func(r rune) bool { return !unicode.IsLetter(r) }), strings.Trim(part, "0123456789") == ""
	isShort := isPlain && utf8.RuneCountInString(part) < 4
	isWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' }
	for start := 0; ; {
		next := strings.Index(text[start:], part)
		if next < 0 {
			return false
		}
		from := start + next
		end := from + len(part)
		start = from + 1
		for start < len(text) && !utf8.RuneStart(text[start]) {
			start += 1
		}
		before, _ := utf8.DecodeLastRuneInString(text[:from])
		after, size := utf8.DecodeRuneInString(text[end:])
		following, _ := utf8.DecodeRuneInString(text[min(len(text), end+size):])
		if from != 0 && (isWord(before) || before == '.') || end != len(text) && (isWord(after) || after == '.' && isWord(following)) {
			continue
		}
		isBelow, isAbove := from != 0 && before == '/', end != len(text) && after == '/'
		if isAbove && isWord(following) {
			// it goes on into the folder, and names what is there
			continue
		}
		parent := ""
		if isBelow {
			parent = text[:from-1]
			parent = parent[strings.LastIndexFunc(parent, func(r rune) bool { return !isWord(r) && r != '.' })+1:]
			if above := path.Base(evsPlaceRoot); parent != "" && parent != "." && parent != ".." && (at == 0 && parent != above || at != 0 && parent != parts[at-1]) {
				continue
			}
		}
		isQuoted := from != 0 && end != len(text) && strings.ContainsRune("`'\"*“”‘’«»", before) && strings.ContainsRune("`'\"*“”‘’«»", after)
		switch {
		case isPersons:
			return true
		case isDigits && !(isBelow && at != 0 && parent == parts[at-1]):
		case isShort && !isBelow && !isAbove && !isQuoted:
		default:
			return true
		}
	}
}
