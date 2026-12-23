//go:build !ios_extension && !sidecar_http

// A pack can propose changes inside its own EVS branch. Only the trusted
// Harness reads and prepares commits for a personal kind 26 decision.
package sidecar

import (
	"context"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The local pipe authenticates the installation, run, base and all commits
// owned by that run since the branch was created. No host credential is
// supplied to the caller or embedded in any object.
type programImportBranch struct {
	Version *ProgramVersion
	Run     Id
	// The repository in the person's store, as a ur:// remote names it.
	Repository string
	// The repository at the person's git host, where a pull request opens. Empty
	// is the same name.
	Host string
	// The committer mail of a commit rewritten here, whose store takes a new
	// commit only from the client that pushes it. Empty keeps the commit's own.
	Committer string
	// Optional pack proposal. Neither field grants publication.
	Title   string
	Body    string
	Target  string
	Branch  string
	Base    EvsGitOid
	Tip     EvsGitOid
	Commits []EvsGitOid
	Objects EvsGitObjectSource
	// Ends the use of Objects, nil for none.
	release func()
}

// Lets the branch's objects go. The branch is not read after it.
func (self *programImportBranch) close() {
	if self.release != nil {
		self.release()
	}
}

// A repository of the store as a remote may name it: owner/name, or until the
// config repo carries names the network and the repository's id (§13.4).
func importStoreRepository(name string) bool {
	if importRepository(name) {
		return true
	}
	remote, err := ParseGitRemoteUrl(gitRemoteScheme + name)
	return err == nil && remote.String() == gitRemoteScheme+name
}

// The trusted caller may only offer this literal fetch for the same EVS ref.
// Restrict every inserted component to a shell-safe Git name.
func (self *programImportBranch) fetch() (string, error) {
	if self == nil || self.Run == (Id{}) || self.Version == nil || self.Version.Source != RecordSourceApprover ||
		self.Version.EntryId == (Id{}) || self.Version.Program == nil || self.Version.Program.Id == (Id{}) {
		return "", errProgramPullParked
	}
	p := self.Version.Program
	if p.Kind != ProgramKindImport || p.Trusted || !p.Import.installed() || p.Import.Removed || p.Import.Name != p.Name ||
		!importStoreRepository(self.Repository) || !strings.HasPrefix(self.Branch, "ur/"+p.Name+"/") || self.Branch == self.Target ||
		GitCheckRefName(GitBranchPrefix+self.Branch) != nil || GitCheckRefName(GitBranchPrefix+self.Target) != nil {
		return "", errProgramPullParked
	}
	command := gitFetchCommand(gitRemoteScheme+self.Repository, self.Branch)
	if command == "" {
		return "", errProgramPullParked
	}
	return command, nil
}

// The address each harness of an import credits itself at, by the word its trailer's name starts with: such a trailer also
// names the model, "Claude Opus 4.5" for one, which no list here could keep up with.
var importHarnessCredits = map[string]string{"claude": "noreply@anthropic.com", "codex": "noreply@openai.com", "openai": "noreply@openai.com",
	"chatgpt": "noreply@openai.com", "gpt": "noreply@openai.com"}

// A mail address is never sufficient by itself to classify a human name
// as a tool, nor a name's first word. Signed additional model names are matched as whole names.
func importAttribution(line string, models []string) bool {
	text := strings.ToLower(strings.TrimSpace(line))
	if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(text, "🤖")), "generated with ") {
		return true
	}
	author, found := strings.CutPrefix(text, "co-authored-by:")
	if !found {
		return false
	}
	author, address, _ := strings.Cut(author, "<")
	author = strings.TrimSpace(author)
	address, _, _ = strings.Cut(address, ">")
	tool, _, _ := strings.Cut(strings.ReplaceAll(author, "-", " "), " ")
	if credit := importHarnessCredits[tool]; credit != "" && strings.TrimSpace(address) == credit {
		return true
	}
	switch author {
	case "claude", "claude code", "chatgpt", "codex", "openai codex", "github copilot", "copilot", "gemini", "gemini cli", "grok", "cursor":
		return true
	}
	for _, model := range models {
		if model != "" && strings.EqualFold(author, model) {
			return true
		}
	}
	return false
}

// Preserve every remaining byte, including line endings and human credit.
func importStripAttribution(text string, models []string) (string, error) {
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return "", errProgramPullParked
	}
	var cleaned strings.Builder
	for line := range strings.Lines(text) {
		if !importAttribution(line, models) {
			cleaned.WriteString(line)
		}
	}
	if strings.TrimSpace(cleaned.String()) == "" {
		return "", errProgramPullParked
	}
	return cleaned.String(), nil
}

// Verify every object identifier, including recursive tree reads. The local
// object reader has no capability to fetch missing objects from a remote.
type importGitReader struct{ source EvsGitObjectSource }

// Read only the exact EVS tree or commit named by the approved reference.
func (self importGitReader) ReadGitObject(ctx context.Context, id EvsGitOid) (string, []byte, error) {
	kind, raw, err := self.source.ReadGitObject(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if kind != evsGitCommitKind && kind != evsGitTreeKind || evsGitObjectOid(kind, raw) != id {
		return "", nil, ErrEvsGitObjectInvalid
	}
	return kind, raw, nil
}

// A tree id cannot stand in for an authenticated commit.
func (self importGitReader) commit(ctx context.Context, id EvsGitOid) (*EvsGitCommit, error) {
	kind, raw, err := self.ReadGitObject(ctx, id)
	if err != nil {
		return nil, err
	}
	if kind != evsGitCommitKind {
		return nil, ErrEvsGitObjectInvalid
	}
	return EvsGitCommitDecode(raw)
}

// Rebuild only the run's unpublished linear range. Merges, additional
// signatures and ambiguous history stay in EVS for the person to handle.
func (self *programImportBranch) prepare(ctx context.Context, request, connection Id, title, body string, models []string) (*programPullProposal, [][]byte, error) {
	if _, err := self.fetch(); err != nil {
		return nil, nil, err
	}
	if request == (Id{}) || connection == (Id{}) || title == "" || !programPlainText(title, false) || self.Objects == nil ||
		self.Base == (EvsGitOid{}) || self.Tip == self.Base || len(self.Commits) == 0 || self.Commits[len(self.Commits)-1] != self.Tip {
		return nil, nil, errProgramPullParked
	}
	repository := self.Host
	if repository == "" {
		repository = self.Repository
	}
	reader := importGitReader{source: self.Objects}
	current, err := reader.commit(ctx, self.Base)
	if err != nil {
		return nil, nil, err
	}
	body, err = importStripAttribution(body, models)
	if err != nil {
		return nil, nil, err
	}
	proposal := &programPullProposal{Request: request, Connection: connection, Program: self.Version.Program.Id, Run: self.Run,
		ImportName: self.Version.Program.Name, ImportEntry: self.Version.EntryId.String(),
		Repository: repository, Store: self.Repository, Target: self.Target, Branch: self.Branch, Base: self.Base.String(), Title: title, Body: body}
	parent, rewritten := self.Base, self.Base
	seen := map[EvsGitOid]bool{self.Base: true}
	files := map[string]bool{}
	var commits [][]byte
	for _, original := range self.Commits {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if seen[original] {
			return nil, nil, errProgramPullParked
		}
		seen[original] = true
		next, err := reader.commit(ctx, original)
		if err != nil {
			return nil, nil, err
		}
		if len(next.ParentOids) != 1 || next.ParentOids[0] != parent || len(next.ExtraHeaders) != 0 || next.HeadersOnly {
			return nil, nil, errProgramPullParked
		}
		message, err := importStripAttribution(string(next.Message), models)
		if err != nil {
			return nil, nil, err
		}
		changes, err := evsGitNetChange(ctx, reader, &current.TreeOid, next.TreeOid)
		if err != nil {
			return nil, nil, err
		}
		for _, change := range changes {
			if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE || change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE {
				if !templatePath(change.Path) {
					return nil, nil, errProgramPullParked
				}
				files[change.Path] = true
			}
		}
		if self.Committer != "" && (message != string(next.Message) || rewritten != parent) {
			committer, err := EvsGitIdentDecode(next.Committer)
			if err != nil {
				return nil, nil, err
			}
			committer.Email = []byte(self.Committer)
			if next.Committer, err = committer.Encode(); err != nil {
				return nil, nil, err
			}
		}
		next.Message = []byte(message)
		next.ParentOids = []EvsGitOid{rewritten}
		raw, err := next.Encode()
		if err != nil {
			return nil, nil, err
		}
		parent, rewritten = original, evsGitObjectOid(evsGitCommitKind, raw)
		commits = append(commits, raw)
		proposal.Commits = append(proposal.Commits, rewritten.String())
		proposal.CommitMessages = append(proposal.CommitMessages, message)
		current = next
	}
	if len(files) == 0 {
		return nil, nil, errProgramPullParked
	}
	proposal.Files = slices.Sorted(maps.Keys(files))
	proposal.NewHead = rewritten.String()
	return proposal, commits, nil
}

// Only an authenticated local host can stage the rewritten commit objects.
// It verifies ownership, absence on the remote and the old EVS tip before
// staging locally. The method does not receive any right to publish.
type programImportPullHost interface {
	programPullHost
	StageImportPull(ctx context.Context, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error
}

// No signed policy or connection leaves the original branch available.
// Ready is intentionally unavailable for an import, even after green CI.
func (self *programImportBranch) review(ctx context.Context, host programImportPullHost, request, connection Id, title, body string, models []string, secrets SafetySecretMatcher) (*programPullReview, string, error) {
	fetch, err := self.fetch()
	if err != nil {
		return nil, "", err
	}
	if host == nil || connection == (Id{}) {
		return nil, fetch, errProgramPullParked
	}
	proposal, commits, err := self.prepare(ctx, request, connection, title, body, models)
	if err != nil {
		return nil, fetch, err
	}
	if err := host.StageImportPull(ctx, self.Tip, proposal.clone(), commits); err != nil {
		return nil, fetch, err
	}
	review, err := proposal.review(ctx, host, secrets)
	if err != nil {
		return nil, fetch, err
	}
	return review, "", nil
}
