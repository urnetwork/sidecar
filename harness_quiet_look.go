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
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var errHarnessQuiet = errors.New("what is said beside a result neither taints a run nor marks it")

// The guard of what a tool looks up of its own accord, to say more of what a call did: it admits what the call's own guard
// admits as the run stands, and nothing that would taint the run, unless the result is an untrusted one already, or mark
// it.
type harnessQuietGuard struct {
	*harnessShellGuard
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

func (self *harnessQuietGuard) taintContent(context.Context) error { return errHarnessQuiet }

type harnessQuietLook struct {
	network harnessDesignNetwork
	files   *scriptFiles
	guard   *harnessQuietGuard
	// The largest file that is read.
	byteCount int64
}

func newHarnessQuietLook(network harnessDesignNetwork, clock Clock, guard *harnessShellGuard) *harnessQuietLook {
	return &harnessQuietLook{network: network, files: &scriptFiles{network: network, clock: clock, settings: DefaultScriptSettings(), agent: true},
		guard: &harnessQuietGuard{harnessShellGuard: guard}, byteCount: DefaultHarnessNoteSettings().ContentByteCount}
}

// A file at a version, 0 for the newest. Nil for one that may not be shown as the run stands, and for one that is large or
// away.
func (self *harnessQuietLook) read(ctx context.Context, place harnessShellPlace, version uint64) *harnessShellRead {
	repo, refusal, err := self.files.repoOf(place.repoId, protocol.AclAction_ACL_ACTION_READ)
	identity := self.network.Identity()
	if refusal != nil || err != nil || identity == nil || self.guard.admitPath(ctx, place.repoId, evsContentRead, place.path) != nil {
		return nil
	}
	args := &EvsReadArgs{Path: place.path, Version: version, NoWait: true, Provenance: true, MaxByteCount: self.byteCount}
	if place.ref != "" {
		args.RefName = []byte(place.ref)
	}
	content := &bytes.Buffer{}
	info, err := repo.ReadHead(withEvsContentGuard(ctx, self.guard), args, content)
	if err != nil || version != 0 && info.Version != version || info.Drop != nil {
		return nil
	}
	if harnessEvsTrust(info, identity.SidecarId) == harnessDesignTrustUntrusted && !self.guard.contentTainted() ||
		info.Provenance.MarksLimitedUse() && !self.guard.call.run.LimitedUse() {
		return nil
	}
	return &harnessShellRead{place: place, version: scriptVersionOf(info), content: content.Bytes()}
}

// The other names in a file's folder, nil where they aren't known.
func (self *harnessQuietLook) beside(ctx context.Context, place harnessShellPlace) []string {
	folder := strings.TrimPrefix(path.Dir(place.path), ".")
	if self.guard.admitPath(ctx, place.repoId, evsContentName, folder) != nil {
		return nil
	}
	reply, err := self.files.list(withEvsContentGuard(ctx, self.guard), &ScriptPlace{RepoId: place.repoId, Ref: place.ref, Path: folder})
	if err != nil || reply.Refusal != nil {
		return nil
	}
	names := []string{}
	for _, entry := range reply.Entries {
		if entry.Generated || entry.Name == path.Base(place.path) {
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

// What a tool that writes one file of the network says of it, once it is written: "" where it can say nothing.
func harnessEvsChangedText(ctx context.Context, look *harnessQuietLook, plan *harnessEvsWritePlan) string {
	if plan.baseQueued != nil {
		return ""
	}
	settings := DefaultHarnessShellNoteSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	place := harnessShellPlace{repoId: plan.repoId, path: plan.path}
	change := &harnessChange{path: plan.file, stood: plan.base != 0, version: plan.base, removed: plan.remove}
	switch {
	case plan.remove:
	case change.stood:
		if read := look.read(ctx, place, plan.base); read != nil {
			change.before = settings.text(read.content)
		}
		change.after = settings.text(plan.content)
	default:
		change.after, change.beside = settings.text(plan.content), look.beside(ctx, place)
	}
	text := harnessChangedText([]*harnessChange{change}, settings.HarnessNoteSettings, look.guard.call.run.checkedText)
	if matcher, err := look.network.ResultMatcher(); err != nil || matcher([]byte(text)) {
		// the file is written, whatever this would have said
		return ""
	}
	return text
}
