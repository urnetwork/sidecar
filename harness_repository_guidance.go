//go:build !ios_extension && !sidecar_http

// Repository instructions (§33.7). A clean current version cannot make an
// earlier import trustworthy. The reader must account for every version in
// the same ref, through the exact version whose bytes are being displayed.
package sidecar

import (
	"context"
	"errors"
	"path"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The first touch wins even when several reads execute in parallel.
type harnessRepositoryGuidance struct {
	stateLock sync.Mutex
	seen      map[string]bool
}

// One key per repository and ref, or local worktree. No I/O under the lock.
func (self *harnessRepositoryGuidance) first(key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.seen[key] {
		return false
	}
	if self.seen == nil {
		self.seen = map[string]bool{}
	}
	self.seen[key] = true
	return true
}

// Only other devices that belong to this same member can supply guidance.
func harnessGuidanceSigner(network harnessDesignNetwork, own Id) func(Id) bool {
	var state *ConfigState
	if native, ok := network.(*harnessSidecarNetwork); ok {
		if verified, _, ok := native.sidecar.computeConfigHead(); ok {
			state = verified
		}
	}
	return func(signer Id) bool {
		if signer == (Id{}) {
			return false
		}
		if own == signer {
			return true
		}
		if state == nil {
			return false
		}
		a, b := state.Sidecar(own), state.Sidecar(signer)
		return a != nil && b != nil && a.MemberId != (Id{}) && a.MemberId == b.MemberId && len(a.TagIds) == 0 && len(b.TagIds) == 0
	}
}

// A dropped, ignored or unavailable version breaks the chain. Whole also
// covers any earlier lifetime of a file that was removed and recreated.
func harnessGuidanceTrusted(history *EvsHistory, info *EvsFileInfo, signer func(Id) bool) bool {
	if history == nil || !history.Whole || history.BelowUnknown || len(history.Versions) == 0 || history.RefId != info.RefId || !signer(info.SignerSidecarId) || harnessEvsTrust(info, info.SignerSidecarId) != harnessDesignTrustOwn {
		return false
	}
	for i, version := range history.Versions {
		if version == nil || version.Ignored || !signer(version.SignerSidecarId) || version.State != "" && version.State != "kept" {
			return false
		}
		if i == 0 && (version.Removed || version.Version != info.Version || version.PushId != info.PushId || version.SignerSidecarId != info.SignerSidecarId) {
			return false
		}
		provenance := version.Provenance
		if provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused {
			return false
		}
	}
	return true
}

// Called after the repo read grant, before emitting a result: the repository's
// instructions, then the skills it has by name.
func (self *harnessDesignResult) guidance(ctx context.Context, network harnessDesignNetwork, repo harnessEvsRepo, repoId Id, ref string) (string, error) {
	call := self.call
	if call == nil || call.guidance == nil || call.guidanceBytes <= 0 || network.RepoKind(repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return "", nil
	}
	identity := network.Identity()
	if identity == nil {
		return "", errHarnessDesignUnenrolled
	}
	if ref == "" {
		ref = harnessEvsMainRef
	}
	if !call.guidance.first("evs:" + repoId.String() + ":" + ref) {
		return "", nil
	}
	runId := call.Run().Id()
	ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	reader := &harnessGuidanceReader{result: self, network: network, repo: repo, repoId: repoId, ref: ref, signer: harnessGuidanceSigner(network, identity.SidecarId)}
	instructions, err := reader.instructions(ctx)
	if err != nil {
		return "", err
	}
	skills, err := reader.skills(ctx, call.guidanceSkillCount)
	if err != nil {
		return "", err
	}
	if instructions != "" && skills != "" {
		instructions += "\n\n"
	}
	return instructions + skills, nil
}

// One repository's first touch.
type harnessGuidanceReader struct {
	result  *harnessDesignResult
	network harnessDesignNetwork
	repo    harnessEvsRepo
	repoId  Id
	ref     string
	signer  func(Id) bool
}

// Whether the path may be read, by the guard that every tool's call goes through.
func (self *harnessGuidanceReader) admits(ctx context.Context, operation harnessRepoOperation, name string) bool {
	target := harnessEvsTarget(ctx, self.network, self.repoId, operation, name)
	target.Ref = self.ref
	return harnessGuard([]harnessGuardTarget{target}) == nil
}

// A file's text up to limit bytes, "" for one that can't be shown, and whether every version of it is the member's own.
func (self *harnessGuidanceReader) read(ctx context.Context, name string, limit int64) (text string, trusted bool, err error) {
	args := &EvsReadArgs{Path: name, MaxByteCount: limit, Provenance: true, NoWait: true, RefName: []byte(self.ref)}
	content := &harnessLimitedBuffer{limit: limit}
	info, err := self.repo.ReadHead(ctx, args, content)
	if errors.Is(err, ErrEvsPathAbsent) {
		return "", false, err
	}
	if err != nil || info == nil || content.over || !utf8.Valid(content.buffer.Bytes()) {
		return "", false, ctx.Err()
	}
	self.result.Meter(int64(content.buffer.Len()))
	if info.Provenance.MarksLimitedUse() {
		if err := self.result.call.Run().Mark(ctx, HarnessMarkLimitedUse); err != nil {
			return "", false, err
		}
	}
	history, err := self.repo.History(ctx, args)
	return content.buffer.String(), err == nil && harnessGuidanceTrusted(history, info, self.signer), ctx.Err()
}

// The text as it goes into a result: the member's own as it is, any other in the fence, with the run marked.
func (self *harnessGuidanceReader) shown(ctx context.Context, text string, trusted bool) (string, error) {
	if trusted {
		self.result.Member()
		return text, nil
	}
	if err := self.result.Untrusted(ctx); err != nil {
		return "", err
	}
	return self.result.Fence(text), nil
}

// A missing AGENTS.md alone selects CLAUDE.md. A refused or oversized file never does.
func (self *harnessGuidanceReader) instructions(ctx context.Context) (string, error) {
	limit, _ := harnessEvsReadLimit(self.network.Mcp())
	limit = min(limit, self.result.call.guidanceBytes)
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		if !self.admits(ctx, harnessRepoRead, name) {
			return "", nil
		}
		text, trusted, err := self.read(ctx, name, limit)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil || text == "" {
			return "", err
		}
		text, err = self.shown(ctx, text, trusted)
		if err != nil {
			return "", err
		}
		return name + "\n" + text, ctx.Err()
	}
	return "", nil
}

// The repository's skills, each its name, its description and its file, up to count of them. The texts stay in their
// files, and the model decides whether to read one. A skill whose file can't be read or names none isn't listed, but it
// counts among the files that are opened, so a folder full of such files ends the search too.
func (self *harnessGuidanceReader) skills(ctx context.Context, count int) (string, error) {
	limit, _ := harnessEvsReadLimit(self.network.Mcp())
	most := DefaultSkillSettings().DescriptionCharCount
	var lines []string
	seen := map[string]bool{}
	trusted, more := true, false
	// each folder may hold a copy of the same skills
	reads := count * len(skillFolders)
	for _, folder := range skillFolders {
		if count <= 0 || !self.admits(ctx, harnessRepoList, folder) {
			continue
		}
		listing, err := self.repo.List(ctx, &EvsReadArgs{Path: folder, NoWait: true, RefName: []byte(self.ref)})
		if err != nil || listing == nil {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			continue
		}
		for _, entry := range listing.Entries {
			if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
				continue
			}
			file := path.Join(folder, string(entry.Name), skillFileName)
			if !programPlainText(file, false) || !self.admits(ctx, harnessRepoRead, file) {
				continue
			}
			if len(lines) == count || reads <= 0 {
				more = true
				break
			}
			reads--
			text, own, err := self.read(ctx, file, limit)
			if errors.Is(err, ErrEvsPathAbsent) {
				continue
			}
			if err != nil {
				return "", err
			}
			name, err := importDeclaredSkill([]byte(text))
			if err != nil || seen[name] {
				continue
			}
			seen[name] = true
			front, _, _ := skillFrontMatter(text)
			description, _ := front["description"].(string)
			lines = append(lines, "- "+name+": "+harnessSkillDescription(description, most)+" ("+file+")")
			trusted = trusted && own
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	if more {
		lines = append(lines, "- and more, in the same folders")
	}
	text, err := self.shown(ctx, strings.Join(lines, "\n"), trusted)
	if err != nil {
		return "", err
	}
	return "The repository's skills by name and description, each a file that can be read:\n" + text, ctx.Err()
}

// A description on one line, cut at most characters.
func harnessSkillDescription(description string, most int) string {
	description = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, description)), " ")
	if characters := []rune(description); most < len(characters) {
		description = strings.TrimSpace(string(characters[:most])) + "…"
	}
	if description == "" {
		return "no description"
	}
	return description
}
