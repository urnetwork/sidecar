//go:build !ios_extension && !sidecar_http

// What a tool looks up of its own accord, to say more of what a call did (DESIGN-COMPUTE §31.5; CO-267): the version that
// stood before a change, the names beside a new file. It opens no more than the call itself may, and neither taints the run
// nor marks it: what would do either isn't given, and the tool says less.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

var errHarnessQuiet = errors.New("what is said beside a result neither taints a run nor marks it")

// The guard of what a tool looks up of its own accord, to say more of what a call did: it admits what the call's own guard
// admits as the run stands, and nothing that would taint the run, unless the result is an untrusted one already, or mark
// it.
type harnessQuietGuard struct {
	*harnessShellGuard
	// What it opens is counted and compared, and no word of it is said (harnessQuietLook.readOwn).
	isCounted bool
}

var _ evsContentGuard = (*harnessQuietGuard)(nil)

func (self *harnessQuietGuard) admitContent(ctx context.Context, repo *EvsRepo, use evsContentUse, path string) error {
	return self.admitPath(ctx, repo.repoId, use, path)
}

func (self *harnessQuietGuard) admitPath(ctx context.Context, repoId Id, use evsContentUse, path string) error {
	marks, err := self.judge(ctx, repoId, use, path)
	if err != nil || !marks {
		return err
	}
	if held, err := self.call.run.Marks(); err != nil || held&HarnessMarkPrivate == 0 {
		return errHarnessQuiet
	}
	return nil
}

func (self *harnessQuietGuard) contentTainted() bool {
	return self.isCounted || self.harnessShellGuard.contentTainted()
}

func (self *harnessQuietGuard) taintContent(context.Context) error {
	if self.isCounted {
		return nil
	}
	return errHarnessQuiet
}

type harnessQuietLook struct {
	network harnessDesignNetwork
	files   *scriptFiles
	guard   *harnessQuietGuard
	// The largest file that is read.
	byteCount int64
}

func newHarnessQuietLook(network harnessDesignNetwork, clock Clock, guard *harnessShellGuard) *harnessQuietLook {
	files := &scriptFiles{network: network, clock: clock, settings: DefaultScriptSettings(), agent: true}
	if call := guard.call; !harnessCopyAway(call) {
		files.agentCopy = func(ctx context.Context, repoId Id) (scriptCopy, error) {
			copied, err := harnessCopyOf(harnessCallContext(ctx, call), network, repoId)
			if err != nil || copied == nil {
				return nil, err
			}
			return copied, nil
		}
	}
	return &harnessQuietLook{network: network, files: files, guard: &harnessQuietGuard{harnessShellGuard: guard}, byteCount: DefaultHarnessNoteSettings().ContentByteCount}
}

// A file as the run's working copy of its repository has it, false where there is none. Nil for one that may not be shown,
// that isn't there or that is large.
func (self *harnessQuietLook) readCopy(ctx context.Context, place harnessShellPlace) (read *harnessShellRead, ok bool) {
	copied, err := self.files.copyFor(ctx, &ScriptPlace{RepoId: place.repoId, Ref: place.ref, Path: place.path})
	if err != nil || copied == nil {
		return nil, err != nil
	}
	defer copied.Close()
	reply, err := self.files.copyRead(copied, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: place.repoId, Path: place.path}})
	if err != nil || reply.Refusal != nil || int64(len(reply.Content)) != reply.Version.ByteCount || self.byteCount < reply.Version.ByteCount {
		return nil, true
	}
	return &harnessShellRead{place: place, version: reply.Version, content: reply.Content}, true
}

// A file at a version, 0 for the newest. Nil for one that may not be shown as the run stands, and for one that is large or
// away.
func (self *harnessQuietLook) read(ctx context.Context, place harnessShellPlace, version uint64) *harnessShellRead {
	read, _ := self.readOrAbsent(ctx, place, version)
	return read
}

// The same, and a file that this agent wrote itself once its run had read something from outside. Such a text may hold a
// stranger's words, so it comes with isCounted: its lines are counted and compared, and none of them is said. The run read
// what is in it, and it has been tainted since. isEdited is whether the run changed the file, which its working copy
// doesn't say.
func (self *harnessQuietLook) readOwn(ctx context.Context, place harnessShellPlace, version uint64, isEdited bool) *harnessShellRead {
	read, call := self.read(ctx, place, version), self.guard.call
	if read != nil || !call.run.Tainted() {
		return read
	}
	look := *self
	look.guard = &harnessQuietGuard{harnessShellGuard: self.guard.harnessShellGuard, isCounted: true}
	read = look.read(ctx, place, version)
	if read == nil || !(read.agentId != nil && *read.agentId == call.AgentId()) && !(read.version.Copied && isEdited) {
		return nil
	}
	read.isCounted = true
	return read
}

// The same as read, and whether it is nil since there is no such version.
func (self *harnessQuietLook) readOrAbsent(ctx context.Context, place harnessShellPlace, version uint64) (read *harnessShellRead, isAbsent bool) {
	repo, refusal, err := self.files.repoOf(place.repoId, protocol.AclAction_ACL_ACTION_READ)
	identity := self.network.Identity()
	if refusal != nil || err != nil || identity == nil || self.guard.admitPath(ctx, place.repoId, evsContentRead, place.path) != nil {
		return nil, false
	}
	if version == 0 {
		if read, ok := self.readCopy(withEvsContentGuard(ctx, self.guard), place); ok {
			return read, false
		}
	}
	args := &EvsReadArgs{Path: place.path, Version: version, NoWait: true, Provenance: true, MaxByteCount: self.byteCount}
	if place.ref != "" {
		args.RefName = []byte(place.ref)
	}
	content := &bytes.Buffer{}
	info, err := repo.ReadHead(withEvsContentGuard(ctx, self.guard), args, content)
	if err != nil || version != 0 && info.Version != version || info.Drop != nil {
		return nil, errors.Is(err, ErrEvsPathAbsent)
	}
	if harnessEvsTrust(info, identity.SidecarId) == harnessDesignTrustUntrusted && !self.guard.contentTainted() ||
		info.Provenance.MarksLimitedUse() && !self.guard.call.run.LimitedUse() {
		return nil, false
	}
	read = &harnessShellRead{place: place, version: scriptVersionOf(info), content: content.Bytes()}
	if info.Provenance != nil {
		read.agentId = info.Provenance.AgentId
	}
	return read, false
}

// A version of a file as it may be shown, without its text where that isn't ours to look at here.
func (self *harnessQuietLook) version(ctx context.Context, place harnessShellPlace, version uint64, agentId Id, check func(text string) string) *harnessFileVersion {
	return self.versionOf(version, agentId, check, func() (*harnessShellRead, bool) { return self.readOrAbsent(ctx, place, version) })
}

// The same with the versions that readOwn gives, for whoever quotes no line of one that has isCounted.
func (self *harnessQuietLook) versionOwn(ctx context.Context, place harnessShellPlace, version uint64, agentId Id, check func(text string) string) *harnessFileVersion {
	return self.versionOf(version, agentId, check, func() (*harnessShellRead, bool) {
		if read, isAbsent := self.readOrAbsent(ctx, place, version); read != nil || isAbsent {
			return read, isAbsent
		}
		return self.readOwn(ctx, place, version, false), false
	})
}

func (self *harnessQuietLook) versionOf(version uint64, agentId Id, check func(text string) string, look func() (*harnessShellRead, bool)) *harnessFileVersion {
	held := &harnessFileVersion{version: version}
	read, isAbsent := look()
	if held.isAbsent = isAbsent; read == nil {
		return held
	}
	held.isCounted = read.isCounted
	text := check(string(read.content))
	held.text, held.time = &text, harnessTimeZoneOf(self.network).MillisText(read.version.TimeMillis)
	held.isOwn = read.agentId != nil && *read.agentId == agentId
	return held
}

// The other names in a file's folder, nil where they aren't known.
func (self *harnessQuietLook) beside(ctx context.Context, place harnessShellPlace) []string {
	folder := place
	folder.path = path.Dir(place.path)
	names := self.names(ctx, folder)
	return slices.DeleteFunc(names, func(name string) bool { return name == path.Base(place.path) })
}

// The names in a folder, a folder's with / at its end. None for one that isn't there, nil where they aren't known.
func (self *harnessQuietLook) names(ctx context.Context, place harnessShellPlace) []string {
	if place.path == "." {
		place.path = ""
	}
	if self.guard.admitPath(ctx, place.repoId, evsContentName, place.path) != nil {
		return nil
	}
	reply, err := self.files.list(withEvsContentGuard(ctx, self.guard), &ScriptPlace{RepoId: place.repoId, Ref: place.ref, Path: place.path})
	if err != nil {
		return nil
	}
	if reply.Refusal != nil {
		if reply.Refusal.Kind == ScriptAbsent {
			return []string{}
		}
		return nil
	}
	names := []string{}
	for _, entry := range reply.Entries {
		if entry.Generated {
			continue
		}
		name := entry.Name
		if entry.Folder {
			name += "/"
		}
		names = append(names, name)
	}
	return names
}

// Where the text still stands that a change of one file replaced in it, "" for a change that isn't one.
func (self *harnessQuietLook) stillStands(ctx context.Context, change *harnessChange, memory *harnessRunMemory, settings *HarnessShellNoteSettings) string {
	check := self.guard.call.run.checkedText
	if change.before == nil || change.after == nil || !utf8.ValidString(*change.before) || !utf8.ValidString(*change.after) {
		return ""
	}
	text, now := harnessReplacedText(*change.before, *change.after)
	if !harnessIsPhrase(text) || check(text) != text || harnessIsAmount(text) || harnessHasDay(text) {
		return ""
	}
	names, now := memory.replacedIn(text, now, []string{change.path}, settings)
	changed := map[int]bool{}
	for _, pair := range harnessCompare(*change.before, *change.after).pairs {
		changed[pair.after+1] = true
	}
	places := harnessPlacesOf(ctx, self.network, self.files.clock.Now())
	look := &harnessStillLook{look: self, places: places, fileCount: settings.InsideCount, time: settings.InsideTime,
		asked: self.guard.call.agent.personWords(), now: now, replacedNames: names,
		saved: func(place harnessShellPlace) []byte {
			if places.File(EvsPlace{RepoId: place.repoId, Path: place.path}) == change.path {
				return []byte(*change.after)
			}
			return nil
		}, isReplaced: func(name string, number int) bool { return name == change.path && changed[number] }}
	look.search(ctx, text)
	return look.said(text, check, settings.HarnessNoteSettings)
}

// What a tool that writes one file of the network says of it, once it is written: "" where it can say nothing.
func harnessEvsChangedText(ctx context.Context, look *harnessQuietLook, plan *harnessEvsWritePlan) string {
	settings := DefaultHarnessShellNoteSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	place := harnessShellPlace{repoId: plan.repoId, path: plan.path}
	edited := look.guard.call.edited
	change := &harnessChange{path: plan.file, stood: plan.base != 0 || plan.baseQueued != nil, version: plan.base, removed: plan.remove, edited: edited}
	if plan.standing != nil {
		change.stood = plan.standing.isThere
	}
	memory := (*harnessRunMemory)(nil)
	if call := look.guard.call; call.agent != nil {
		memory = call.agent.runMemory(call.run.runId)
	}
	switch {
	case plan.remove:
	case change.stood:
		read := (*harnessShellRead)(nil)
		if plan.standing != nil {
			read = plan.standing.read
		} else if plan.baseQueued == nil {
			file := memory.file(change.path)
			read = look.readOwn(ctx, place, plan.base, file != nil && file.isEdited)
		}
		change.stoodAs(read, settings, look.guard.call.run.Tainted())
		change.after = settings.text(plan.content)
	default:
		change.after, change.beside = settings.text(plan.content), look.beside(ctx, place)
	}
	shown := *change
	if file := memory.file(change.path); file != nil {
		if shown.isOwn, shown.origin = file.isMade, file.origin; file.version != 0 {
			shown.version = file.version
		}
	}
	shown.sources = memory.tablesRead()
	memory.changed([]*harnessChange{change})
	check := look.guard.call.run.checkedText
	left := harnessLeftNumbersOf(look.guard.call.leftNumbers, look.guard.call.agent.personWords(), check, settings.HarnessNoteSettings)
	text := harnessChangedTextWith(left, []*harnessChange{&shown}, 0, settings.HarnessNoteSettings, check)
	if stands := look.stillStands(ctx, change, memory, settings); stands != "" {
		text += "\n" + stands
	}
	if plan.base != 0 && plan.standing == nil && !change.removed {
		back := &harnessHalfBack{look: look, place: place, name: change.path, base: plan.base, agentId: look.guard.call.AgentId(), memory: memory, settings: settings}
		text = strings.Join(append([]string{text}, back.said(ctx, change.before, change.after)...), "\n")
	}
	text = edited.after(text, check)
	if matcher, err := look.network.ResultMatcher(); err != nil || matcher([]byte(text)) {
		// the file is written, whatever this would have said
		return ""
	}
	return text
}
