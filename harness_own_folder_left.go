//go:build !ios_extension && !sidecar_http

// A file for the person that stands in the agent's own folder alone, at a run's end (DESIGN-COMPUTE §36.10). They never see
// that folder, and a model says that it saved the file "in the /tmp directory" and leaves it at that. It is known by the
// record and not by how the last message spells it: nothing of the person's was changed, and the run wrote a file there whose
// name stands in their words or in that message. A copy of one of their files is no such one, nor is what a checkout holds.
//
// The call that puts it where they find it comes with it where that place is known (harnessTableHome) and the file is right
// as it is.

package sidecar

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// answer is the last message, and told what else is to be told: a table that has a call of its own is told by that.
func (self *harnessAgent) keptToItself(ctx context.Context, answer string, told []*harnessEndFact) []*harnessEndFact {
	memory, workspace, network := self.runMemory(self.run.runId), self.workspace, self.harness.network
	drafts, theirs := []*harnessRemembered{}, []string{}
	memory.stateLock.Lock()
	isPlaceChanged := memory.isPlaceChanged
	for _, file := range memory.files {
		if memory.written[file.name] && !file.isGone && harnessInShellFolder(file.name) {
			held := *file
			drafts = append(drafts, &held)
		}
	}
	for _, read := range memory.texts {
		theirs = append(theirs, read.name)
	}
	for _, table := range memory.tables {
		theirs = append(theirs, table.name)
	}
	memory.stateLock.Unlock()
	if isPlaceChanged || workspace == nil || network == nil {
		return nil
	}
	asked, names := self.askedWhole(), []string{}
	add := func(name string) {
		held, ok := harnessShellPath(workspace, name)
		if !ok || slices.Contains(names, name) || !self.run.plainName(name) {
			return
		}
		if info, _, err := workspace.Stat(held); err == nil && info.Mode().IsRegular() && harnessPathInClone(workspace, held) == "" {
			names = append(names, name)
		}
	}
	for _, name := range harnessShellNamePattern().FindAllString(answer, -1) {
		add(strings.TrimRight(name, ".,:;"))
	}
	for _, draft := range drafts {
		isCopy := slices.ContainsFunc(theirs, func(name string) bool { return isEvsPlaceText(name) && path.Base(name) == path.Base(draft.name) })
		if !isCopy && (harnessNamedAs(asked, draft.name) != "" || harnessNamedAs(answer, draft.name) != "") {
			add(draft.name)
		}
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		return slices.ContainsFunc(told, func(fact *harnessEndFact) bool {
			return fact.call != "" && fact.file != "" && path.Base(fact.file) == path.Base(name)
		})
	})
	if len(names) == 0 {
		return nil
	}
	call := self.newLoopCall(self.run, &HarnessPiToolCall{Name: "read"})
	ctx, cancel := context.WithTimeout(harnessCallContext(ctx, call), DefaultHarnessShellNoteSettings().Time)
	defer cancel()
	home := &harnessTableHome{look: newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call}),
		places: harnessPlacesOf(ctx, network, self.harness.clock.Now()), memory: memory, asked: asked}
	facts := []*harnessEndFact{}
	for _, name := range names[:min(len(names), harnessEndFactCount)] {
		fact := &harnessEndFact{text: path.Base(name) + " stands only in your own folder, as " + name + ". Your person never sees it, and nothing of theirs was changed"}
		facts = append(facts, fact)
		held, _ := harnessShellPath(workspace, name)
		data, _, err := workspace.ReadFile(held, DefaultHarnessNoteSettings().ContentByteCount)
		content := string(data)
		if err == nil && strings.TrimSpace(content) == "" {
			fact.text += ". It is empty"
			continue
		}
		if flaw := harnessTableFlawLeft(&harnessChange{path: name, after: &content, sources: memory.tablesRead()}, &harnessRemembered{}); err == nil && flaw != "" {
			fact.text += ". Mend it first: " + flaw
			continue
		}
		if target := home.draftTarget(ctx, name); err == nil && target != "" {
			fact.text, fact.file, fact.call = fact.text+". To put it where they find it", target, "cp "+harnessNoteWord(name)+" "+harnessNoteWord(target)
			continue
		}
		fact.text += ". Put it under " + evsPlaceRoot + " where their words want it. If they leave the place open, choose one and say which"
	}
	return facts
}

// Where the person's words want a draft to stand, by its whole name, "" where they don't say: at the path that they give, or,
// for a table that they name, beside those that it was made from.
func (self *harnessTableHome) draftTarget(ctx context.Context, draft string) string {
	name, sources := harnessNamedAs(self.asked, draft), []string{}
	if name == "" || !isEvsPlaceText(name) && !harnessIsCsvName(name) {
		return ""
	}
	for _, table := range self.memory.tablesMade() {
		sources = append(sources, table.files...)
	}
	if len(sources) == 0 {
		for _, table := range self.memory.tablesRead() {
			sources = append(sources, table.name)
		}
	}
	target := self.at(ctx, name, sources)
	if target == nil || target.content != nil || !self.look.guard.call.run.plainName(target.name) {
		return ""
	}
	return target.name
}

// The word of a text that names a file, with the folders that stand before it there, "" for none.
func harnessNamedAs(text string, name string) string {
	for _, word := range strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`*“”„‘’«»,;()[]<>", r)
	}) {
		if word = strings.TrimRight(word, ".:!?"); strings.EqualFold(path.Base(word), path.Base(name)) {
			return word
		}
	}
	return ""
}

var harnessShellNamePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(harnessShellFolder) + "/[^\\s'\"`)\\]>*]+")
})
