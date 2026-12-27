//go:build !ios_extension && !sidecar_http && !js

// Real Git object encoding and tree comparisons, with a synthetic host.
// No repository or outward connection is touched.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type importFixtureObject struct {
	kind string
	raw  []byte
}
type importFixtureGit map[EvsGitOid]importFixtureObject

func (self importFixtureGit) put(kind string, raw []byte) EvsGitOid {
	id := evsGitObjectOid(kind, raw)
	self[id] = importFixtureObject{kind: kind, raw: bytes.Clone(raw)}
	return id
}

func (self importFixtureGit) ReadGitObject(ctx context.Context, id EvsGitOid) (string, []byte, error) {
	held, ok := self[id]
	if !ok {
		return "", nil, ErrEvsGitObjectMissing
	}
	return held.kind, bytes.Clone(held.raw), nil
}

// Three trees, two extra commits, one human author and two tool trailers.
func testImportBranch(t *testing.T) *programImportBranch {
	t.Helper()
	program, _ := testProgramImportDefinition(t)
	source := importFixtureGit{}
	branch := &programImportBranch{Version: &ProgramVersion{Source: RecordSourceApprover, EntryId: NewId(), Program: program},
		Run: NewId(), Repository: "acme/api", Target: "main", Branch: "ur/" + program.Name + "/rate-limits", Objects: source}
	author := []byte("A developer <dev@example.org> 123456789 +0000")
	for _, text := range []string{"base", "first", "second"} {
		blob := source.put(evsGitBlobKind, []byte(text))
		tree, err := (&EvsGitTree{Entries: []EvsGitTreeEntry{{Mode: EvsGitModeFile, Name: []byte("rates.go"), Oid: blob}}}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		commit := &EvsGitCommit{Author: author, Committer: author, TreeOid: source.put(evsGitTreeKind, tree), Message: []byte(text + "\n")}
		if text != "base" {
			commit.ParentOids = []EvsGitOid{branch.Tip}
			commit.Message = append(commit.Message, []byte("\nCo-Authored-By: Claude <bot@example.org>\nGenerated with a tool\nCo-Authored-By: Claude Jones <cj@example.org>\n")...)
		}
		raw, err := commit.Encode()
		if err != nil {
			t.Fatal(err)
		}
		branch.Tip = source.put(evsGitCommitKind, raw)
		if text == "base" {
			branch.Base = branch.Tip
		} else {
			branch.Commits = append(branch.Commits, branch.Tip)
		}
	}
	return branch
}

// All staged data stays on the EVS side until the exact approval.
type testImportPullHost struct {
	*testProgramPullHost
	t      *testing.T
	branch *programImportBranch
}

func (self *testImportPullHost) StageImportPull(ctx context.Context, oldTip EvsGitOid, p programPullProposal, commits [][]byte) error {
	if oldTip != self.branch.Tip || len(commits) != 2 || len(p.Commits) != 2 || len(p.CommitMessages) != 2 ||
		p.NewHead == oldTip.String() || !slices.Equal(p.Files, []string{"rates.go"}) || strings.Contains(p.Body, "Generated with") {
		self.t.Fatal("incomplete branch review")
	}
	parent := self.branch.Base
	for i, raw := range commits {
		commit, err := EvsGitCommitDecode(raw)
		if err != nil || len(commit.ParentOids) != 1 || commit.ParentOids[0] != parent || bytes.Contains(commit.Message, []byte("Generated with")) ||
			bytes.Contains(commit.Message, []byte("bot@example")) || !bytes.Contains(commit.Message, []byte("Claude Jones")) || string(commit.Message) != p.CommitMessages[i] {
			self.t.Fatal("did not preserve linear history and human credit")
		}
		parent = evsGitObjectOid(evsGitCommitKind, raw)
		if parent.String() != p.Commits[i] {
			self.t.Fatal("wrong staged object")
		}
	}
	body, err := json.Marshal(map[string]any{"title": p.Title, "body": p.Body, "head": p.Branch, "base": p.Target, "draft": true})
	if err != nil {
		return err
	}
	self.view.Prefix = "ur/" + p.ImportName + "/"
	self.view.ImportName = p.ImportName
	self.view.ImportEntry = p.ImportEntry
	self.view.ImportCurrent = true
	self.view.Program = p.Program
	self.view.Base = p.Base
	self.view.Draft.RepoId = p.Connection
	self.view.Draft.Body = string(body)
	return nil
}

func TestProgramImportPull(t *testing.T) {
	ctx := t.Context()
	branch := testImportBranch(t)
	if _, fetch, err := branch.review(ctx, nil, NewId(), Id{}, "Add rate limits", "Body", nil, testServiceSecrets{}); err == nil ||
		fetch != "git fetch ur://acme/api refs/heads/"+branch.Branch {
		t.Fatal("missing local branch fallback")
	}
	for _, stop := range []string{"expired", "replaced", "policy", ""} {
		_, base := testProgramPull()
		host := &testImportPullHost{testProgramPullHost: base, t: t, branch: branch}
		if stop == "policy" {
			host.view.PolicyAllowsGit = false
		}
		review, fetch, err := branch.review(ctx, host, NewId(), NewId(), "Add rate limits", "Limit requests.\nGenerated with fixture", nil, testServiceSecrets{})
		if stop == "policy" {
			if err == nil || review != nil || fetch == "" || host.pushes != 0 {
				t.Fatal("missing policy bypass")
			}
			continue
		}
		if err != nil || fetch != "" || host.pushes != 0 || host.sends != 0 {
			t.Fatalf("review %v", err)
		}
		if review.deliver(ctx, host) == nil || host.pushes != 0 {
			t.Fatal("implicit approval")
		}
		p := review.proposal
		host.permit = &programPullPermit{Request: p.Request, Joint: review.digest, Action: p.Action, EffectKey: ApprovalEffectKey(p.Request, p.Action)}
		if stop == "expired" {
			host.view.ImportCurrent = false
		}
		if stop == "replaced" {
			host.view.ImportEntry = NewId().String()
		}
		err = review.deliver(ctx, host)
		if stop != "" {
			if err == nil || host.pushes != 0 || host.sends != 0 {
				t.Errorf("accepted %s", stop)
			}
			continue
		}
		if err != nil || host.pushes != 1 || host.sends != 1 {
			t.Fatalf("wrong effects %v", err)
		}
		host.passing = true
		host.ciHead = p.NewHead
		host.view.ReadyGranted = true
		if review.ready(ctx, host) == nil || host.readyCount != 0 {
			t.Fatal("import marked ready")
		}
	}
}

func TestProgramImportBranchRefusals(t *testing.T) {
	for name, change := range map[string]func(*programImportBranch){
		"default":   func(b *programImportBranch) { b.Branch = b.Target },
		"other":     func(b *programImportBranch) { b.Branch = "ur/other/topic" },
		"command":   func(b *programImportBranch) { b.Branch += ";command" },
		"gap":       func(b *programImportBranch) { b.Commits = b.Commits[1:] },
		"duplicate": func(b *programImportBranch) { b.Commits = append(b.Commits, b.Tip) },
		"removed":   func(b *programImportBranch) { b.Version.Program.Import.Removed = true },
		"forged": func(b *programImportBranch) {
			objects := b.Objects.(importFixtureGit)
			objects[b.Tip] = objects[b.Base]
		},
	} {
		b := testImportBranch(t)
		change(b)
		if _, _, err := b.prepare(t.Context(), NewId(), NewId(), "Test", "Body", nil); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

// A harness signs its own credit with the model's name, which changes with every model. It goes by the harness's word and
// the address the harness signs with, together: a person of that name, or at an address of theirs, keeps their credit.
func TestProgramImportAttribution(t *testing.T) {
	models := []string{"Qwen3.8 27B"}
	for line, credits := range map[string]bool{
		"Co-Authored-By: Claude <bot@example.org>":                                     true,
		"Co-Authored-By: Claude Opus 4.5 <noreply@anthropic.com>":                      true,
		"co-authored-by: Claude Code (Sonnet 4.5, 1M context) <NoReply@anthropic.com>": true,
		"Co-authored-by: Codex CLI <noreply@openai.com>":                               true,
		"Co-authored-by: GPT-5-Codex <noreply@openai.com>":                             true,
		"Co-authored-by: Qwen3.8 27B <model@example.org>":                              true,
		"🤖 Generated with [Claude Code](https://claude.example)":                       true,
		"Co-Authored-By: Claude Jones <cj@example.org>":                                false,
		"Co-Authored-By: Claude Opus <claude.opus@example.org>":                        false,
		"Co-Authored-By: Dana <noreply@anthropic.com>":                                 false,
		"Co-Authored-By: Claudette <noreply@anthropic.com>":                            false,
		"Co-Authored-By: Marc <marc@example.org>":                                      false,
		"Reviewed-By: Claude Opus 4.5 <noreply@anthropic.com>":                         false,
	} {
		kept, err := importStripAttribution("Add rate limits\n\n"+line+"\n", models)
		if err != nil || strings.Contains(kept, line) == credits {
			t.Errorf("%q: kept %q, %v", line, kept, err)
		}
	}
}
