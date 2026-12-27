//go:build !ios_extension && !sidecar_http

// The suppression a person's yes allows (DESIGN-COMPUTE §41.11): "Suppress SA4006 at api/user.go:42?" answered yes lets
// the next run add exactly that line's suppression, with the agent's reason.
//
//	whose     only an answer signed by the person's own untagged device counts. A runner reads it from the thread and
//	          can't write one, and the thread's id must be the one its own rule, file and line come to
//	what      the Harness writes the suppression, never the agent, in the one form the finding's tool reads, for that rule
//	          on that line. A tool, a rule or a line it has no form for stays a finding
//	still     the line's text must be the one the person was asked about, wherever it stands by now
//	after     it goes in after the agent's own work was reviewed without it, and the guard then allows that one line
//
// A sweep's question to the code's owner, "Remove it?", is answered in the same way (§41.18). Its yes writes nothing: it
// is the outside signal that lets the agent delete that one name, while its line still reads as it did.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The answers of a finding's question, sidecar's own words.
const (
	templateAnswerYes = "Yes"
	templateAnswerNo  = "No"
)

// What a question's Why starts with, before the agent's reason.
const templateAgentSays = "The agent says: "

// One finding the person said yes to.
type templateAnsweredFinding struct {
	templateAskedFinding
	Reason string
	Thread Id
	// The question a sweep asked the code's owner, "" for one that asked for a suppression.
	Owner string
}

// A yes made into its one edit. Above, After is a line of its own before the finding's; else it takes the line's place.
type templateAnsweredEdit struct {
	digest string
	above  bool
	// The line as the finding's file has it, without its indent.
	after  string
	grant  templateSuppression
	thread Id
}

// What an answer needs of a run's workspace: the runner's wrapper holds every later check to the finished tree.
type templateAnswerWorkspace interface {
	answer(tree map[string]string, grants []templateSuppression) error
}

var _ templateAnswerWorkspace = (*programTemplateRun)(nil)

// The rule and the place a finding's thread names, nil for a thread of another kind.
func (self *Thread) askedFinding() *templateAskedFinding {
	if self.Kind != ThreadKindQuestion || self.What != ThreadWhatFinding || len(self.Where.Paths) != 1 || len(self.Where.Fingerprint) == 0 {
		return nil
	}
	file := self.Where.Paths[0]
	rule, _, found := strings.Cut(self.Where.Message, " "+file+":")
	if !found || rule == "" {
		return nil
	}
	at, line, ok := templatePlaceOf(self.Where.Message[len(rule)+1:])
	if !ok || at != file {
		return nil
	}
	return &templateAskedFinding{Rule: rule, File: file, Line: line, Digest: slices.Clone(self.Where.Fingerprint)}
}

// The findings of schedule's the person said yes to, from the vault's threads. approved holds the versions their own
// untagged device signed as their act.
func templateAnswers(versions map[Id]*ThreadVersion, approved map[Id]bool, schedule Id) []templateAnsweredFinding {
	var answers []templateAnsweredFinding
	for id, version := range threadNewestVersions(versions) {
		thread := version.Thread
		if version.Forked || !approved[version.EntryId] || thread.State != ThreadStateFinished || thread.Close == nil ||
			thread.Close.By != ThreadCloserPerson || thread.Close.Evidence != ThreadEvidenceAnswer || thread.Close.Text != templateAnswerYes {
			continue
		}
		asked := thread.askedFinding()
		if asked != nil && asked.ownerId(schedule) == id && strings.HasSuffix(thread.Title, templateRemoveQuestion) {
			answers = append(answers, templateAnsweredFinding{templateAskedFinding: *asked, Thread: id, Owner: thread.Title})
			continue
		}
		if asked == nil || asked.id(schedule) != id {
			continue
		}
		reason, said := strings.CutPrefix(thread.Why, templateAgentSays)
		if !said {
			continue
		}
		answers = append(answers, templateAnsweredFinding{templateAskedFinding: *asked, Reason: reason, Thread: id})
	}
	slices.SortFunc(answers, func(a, b templateAnsweredFinding) int { return a.Thread.Cmp(b.Thread) })
	return answers
}

// Reads the answers from the vault that holds the schedule, as the runner sees it.
func (self *ProgramScheduler) templateAnswers(ctx context.Context, start *ProgramScheduledStart) ([]templateAnsweredFinding, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, err
	}
	scope, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	reader := record.Reader()
	if err := reader.Sync(ctx, scope.vaultId); err != nil {
		return nil, err
	}
	var threads *ThreadSettings
	if harness := self.runner.settings.Harness; harness != nil {
		threads = harness.Threads
	}
	threads = threadSettingsOr(threads)
	auth := record.writer.auth()
	entries, _ := reader.EntriesOfKinds(scope.vaultId, 0, RecordKindThread)
	versions, approved := map[Id]*ThreadVersion{}, map[Id]bool{}
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid || entry.State.KeyGone() {
			continue
		}
		body := &protocol.ThreadBody{}
		if proto.Unmarshal(entry.Body, body) != nil {
			continue
		}
		thread, replaces, err := threadFromBody(body, threads)
		if err != nil {
			continue
		}
		header := entry.Header.Header
		writer := recordIdOf(header.GetWriterSidecarId())
		member, ordinary := auth.Member(writer)
		versions[entry.EntryId] = &ThreadVersion{Thread: thread, EntryId: entry.EntryId, Replaces: replaces, Joins: threadJoinsOf(body), WriterSidecarId: writer, TimeMillis: header.GetTimeMillis()}
		approved[entry.EntryId] = ordinary && member == scope.memberId && RecordSource(header.GetSource()) == RecordSourceApprover
	}
	return templateAnswers(versions, approved, start.Approval.Schedule.ScheduleId), store.checkReadVault(ctx, scope.vaultId)
}

// A rule as each tool names it: nothing in it can end a comment or an attribute.
var templateSuppressRule = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^@?[A-Za-z][A-Za-z0-9_:./-]{0,127}$`)
})

// The agent's reason as a comment holds it: one line of plain words, "" where nothing is left.
func templateSuppressReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(" .,;'()_-", r):
			return r
		case r == '/', r == ':':
			return ' '
		}
		return -1
	}, templateResultText(reason, 160))
	reason = strings.Join(strings.Fields(strings.ReplaceAll(reason, "--", " ")), " ")
	return strings.Trim(reason, " -.,;")
}

// The suppression of rule on line, in the form the finding's tool reads. linter is the one a tool that runs several
// names. false where the tool has none on one line, or where the line leaves no room for it.
func templateSuppressLine(tool, linter, rule, line, reason string) (text string, above bool, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || !templateSuppressRule().MatchString(rule) || !templateSuppressRule().MatchString(linter) {
		return "", false, false
	}
	switch tool {
	case "golangci-lint":
		if strings.Contains(line, "//") || strings.Contains(line, "`") {
			// a comment inside a comment or a string is none
			return "", false, false
		}
		if rule != linter {
			reason = rule + " " + reason
		}
		return line + " //nolint:" + linter + " // " + reason, false, true
	case "Ruff", "mypy", "basedpyright":
		if strings.ContainsAny(line, "#\\") || strings.Contains(line, `"""`) || strings.Contains(line, "'''") {
			return "", false, false
		}
		marker := map[string]string{"Ruff": "# noqa: " + rule, "mypy": "# type: ignore[" + rule + "]", "basedpyright": "# pyright: ignore[" + rule + "]"}[tool]
		return line + "  " + marker + "  # " + reason, false, true
	case "ESLint", "typescript-eslint":
		if strings.Contains(line, "//") || strings.Contains(line, "/*") || strings.Contains(line, "`") {
			return "", false, false
		}
		return line + " // eslint-disable-line " + rule + " -- " + reason, false, true
	case "SwiftLint":
		if strings.Contains(line, "//") || strings.Contains(line, `"""`) {
			return "", false, false
		}
		return line + " // swiftlint:disable:this " + rule + " - " + reason, false, true
	case "Biome":
		if !strings.HasPrefix(rule, "lint/") {
			return "", false, false
		}
		return "// biome-ignore " + rule + ": " + reason, true, true
	case "TypeScript":
		return "// @ts-expect-error " + rule + " " + reason, true, true
	}
	return "", false, false
}

// The answers the base's findings still meet, by the finding's place in the run's list.
func (self *templateRun) answered(reports []*templateMachineReport, skipped map[string]bool) map[int]*templateAnsweredEdit {
	edits := map[int]*templateAnsweredEdit{}
	if _, ok := self.work.(templateAnswerWorkspace); !ok || len(self.answers) == 0 {
		return edits
	}
	index, used := 0, map[string]bool{}
	for i, report := range reports {
		active, _ := report.withoutPaused(self.checks[i], skipped)
		for _, finding := range active.findings {
			at := index
			index++
			rule, place := templateFindingPlace(self.checks[i], finding)
			file, line, ok := templatePlaceOf(place)
			lines := strings.Split(self.guard.base[file], "\n")
			if !ok || len(lines) < line {
				continue
			}
			digest := templateLineDigest(lines[line-1])
			for _, answer := range self.answers {
				if answer.Owner != "" || answer.Rule != rule || answer.File != file || fmt.Sprintf("%x", answer.Digest) != digest || used[place+" "+rule] {
					continue
				}
				reason := templateSuppressReason(answer.Reason)
				if marker, _ := self.guard.directive(reason); reason == "" || marker != "" {
					break
				}
				text, above, ok := templateSuppressLine(self.checks[i].Tool, templateFindingName(self.checks[i], finding), rule, lines[line-1], reason)
				if !ok {
					break
				}
				used[place+" "+rule] = true
				edits[at] = &templateAnsweredEdit{digest: digest, above: above, after: text, thread: answer.Thread,
					grant: templateSuppression{File: file, Line: line, Rule: rule, Reason: reason}}
				break
			}
		}
	}
	return edits
}

// tree with each answer's edit on the line it is about, the grants the guard needs for them, and which went in. A line
// the agent's work changed or took away leaves its answer for a later run.
func templateAnswerTree(tree map[string]string, edits map[int]*templateAnsweredEdit) (map[string]string, []templateSuppression, map[int]bool) {
	next, applied := maps.Clone(tree), map[int]bool{}
	var grants []templateSuppression
	for _, index := range slices.Sorted(maps.Keys(edits)) {
		edit := edits[index]
		lines := strings.Split(next[edit.grant.File], "\n")
		at, count := -1, 0
		for i, line := range lines {
			if templateLineDigest(line) != edit.digest {
				continue
			}
			count++
			if i+1 == edit.grant.Line {
				at, count = i, 1
				break
			}
			at = i
		}
		// one suppression in a file at a time: the guard reads each at the line the agent's own tree has
		taken := slices.ContainsFunc(grants, func(grant templateSuppression) bool { return grant.File == edit.grant.File })
		if count != 1 || taken {
			continue
		}
		before := lines[at]
		indent := before[:len(before)-len(strings.TrimLeft(before, " \t"))]
		grant := edit.grant
		grant.Line, grant.Before, grant.After = at+1, before, indent+edit.after
		if edit.above {
			lines = slices.Insert(lines, at, grant.After)
		} else {
			lines[at] = grant.After
		}
		next[grant.File] = strings.Join(lines, "\n")
		grants, applied[index] = append(grants, grant), true
	}
	return next, grants, applied
}

// The guard's word on the person's answers alone: tree is source, reviewed already, with exactly these lines.
func (self *templateGuard) answered(source, tree map[string]string, grants []templateSuppression) error {
	if len(grants) == 0 {
		return ErrProgramInvalid
	}
	files := map[string]bool{}
	for _, grant := range grants {
		files[grant.File] = true
		if self.controlled(grant.File) {
			return ErrProgramStandingNotCovered
		}
	}
	for name := range tree {
		if tree[name] != source[name] && !files[name] {
			return ErrProgramStandingNotCovered
		}
	}
	if len(tree) != len(source) {
		return ErrProgramStandingNotCovered
	}
	for _, grant := range grants {
		// the file is source's with that one line, and nothing else
		lines := strings.Split(source[grant.File], "\n")
		if grant.Line < 1 || len(lines) < grant.Line || lines[grant.Line-1] != grant.Before {
			return ErrProgramStandingNotCovered
		}
		replaced := slices.Clone(lines)
		replaced[grant.Line-1] = grant.After
		inserted := slices.Insert(slices.Clone(lines), grant.Line-1, grant.After)
		if text := tree[grant.File]; text != strings.Join(replaced, "\n") && text != strings.Join(inserted, "\n") {
			return ErrProgramStandingNotCovered
		}
	}
	guard := *self
	guard.base, guard.grants = source, grants
	return guard.review(tree)
}

// See templateAnswerWorkspace. The guest's finished work is what it returned with the person's answers on it, and
// nothing else may stand between the two.
func (self *programTemplateRun) answer(tree map[string]string, grants []templateSuppression) error {
	if self.guard == nil || self.retained || len(tree) == 0 {
		return ErrProgramStandingNotCovered
	}
	source := self.guard.base
	if self.candidate != nil {
		source = self.candidate
	}
	if err := self.guard.review(source); err != nil {
		return err
	}
	if err := self.guard.answered(source, tree, grants); err != nil {
		return err
	}
	self.source, self.grants, self.candidate = maps.Clone(source), slices.Clone(grants), maps.Clone(tree)
	return nil
}

// The guard's word on the finished pair, the person's answers apart from the agent's own work.
func (self *programTemplateRun) reviewed(candidate map[string]string) error {
	if self.source == nil {
		return self.guard.review(candidate)
	}
	return errors.Join(self.guard.review(self.source), self.guard.answered(self.source, candidate, self.grants))
}
