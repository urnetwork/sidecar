//go:build !ios_extension

// The person's single approval for Finish, Finish all or a repository's standing policy (§36.12, QD-1923).
// The whole plan travels in CanonicalAction.device_action. An approver reconstructs both the card and every
// permitted argument vector from that plan. Neither a title nor a command string supplied by an agent authorizes it.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The git object format of the workspace (EvsGitOid).
	threadFinishOidByteCount = 20
	ThreadFinishTool         = "threads_finish"
	ThreadFinishMerge        = "merge"
	ThreadFinishPull         = "pull_request"
)

// An ordered set of work items, or one standing approval. A policy covers only this repository and destination.
type ThreadFinishPlan struct {
	Items  []ThreadFinishStep `json:"items"`
	Always bool               `json:"always,omitempty"`
}

// One entry in the preview. Branch and target tips pin the conflict check. Run names the authorized execution,
// and Where names its host in terms the person knows. Check descriptions do not grant permission to run commands.
type ThreadFinishStep struct {
	After       string   `json:"after,omitempty"`
	Thread      string   `json:"thread"`
	Version     string   `json:"version"`
	Repository  string   `json:"repository"`
	Branch      string   `json:"branch"`
	Tip         string   `json:"tip"`
	Target      string   `json:"target"`
	Base        string   `json:"base"`
	Destination string   `json:"destination"`
	Remote      string   `json:"remote"`
	Practice    string   `json:"practice"`
	Commit      []string `json:"commit,omitempty"`
	Update      bool     `json:"update"`
	Conflict    bool     `json:"conflict"`
	Run         string   `json:"run"`
	Session     string   `json:"session,omitempty"`
	Content     string   `json:"content,omitempty"`
	Where       string   `json:"where"`
	Checks      []string `json:"checks"`
}

// All ids on this surface use the same compact lowercase encoding as HarnessThreadView.
func threadFinishHex(value string, size int) bool {
	if len(value) != 2*size || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && !bytes.Equal(decoded, make([]byte, size))
}

// Whether value is the id of a thread, a run or a reviewed version as the step's signed text has it.
func threadFinishId(value string) bool {
	id, err := ParseIdDigits(value)
	return err == nil && id != (Id{})
}

// Reject control characters before serialization, including a newline that could imitate another preview field.
func threadFinishText(value string) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) != "" && strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) < 0
}

// Keep the hook to literal git arguments. No URL, option or revision expression is a branch or remote name.
func threadFinishRef(name string) bool {
	for _, component := range strings.Split(name, "/") {
		if component == "" || strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return !strings.HasSuffix(name, ".") && name != "@" && name != "HEAD" && threadFinishText(name) && !strings.HasPrefix(name, "-") && !strings.ContainsAny(name, " :\\^~*?[") &&
		!strings.Contains(name, "..") && !strings.Contains(name, "@{") && !strings.HasPrefix(name, "/") &&
		!strings.HasSuffix(name, "/") && !strings.Contains(name, "//")
}

// Whether the person's own device merges the step: the work needs no session and goes to a repository in EVS, so the
// merge is made in that device's memory, and no checkout is any part of it (§36.12).
func (self ThreadFinishStep) alone() bool {
	return self.Session == "" && strings.HasPrefix(self.Destination, "ur://")
}

// The sequence of merges the step is one of: everything that goes to one repository in EVS, whichever enclave of the
// person's holds it, or everything of one checkout. A saved run's address names the network by its label and an
// enclave's by its id, so the repository's own id tells.
func (self ThreadFinishStep) lane() string {
	if !self.alone() {
		return strings.TrimRight(self.Repository, "/")
	}
	if _, id, found := strings.Cut(self.Destination, "/id:"); found {
		return "id:" + strings.ToLower(strings.ReplaceAll(id, "-", ""))
	}
	return self.Destination
}

// QD-2162. A linked pair is one exact personal merge sequence: on the same
// registered checkout by the same session, or into the same repository in EVS
// by the person's own device, which may be two branches of one run, two
// enclaves' branches, or a branch and its uncommitted files. An id alone never
// resolves a predecessor across plans.
func (self ThreadFinishStep) follows(previous ThreadFinishStep) bool {
	if self.alone() != previous.alone() || self.lane() != previous.lane() {
		return false
	}
	if !self.alone() && (self.Repository != previous.Repository || self.Destination != previous.Destination || self.Where != previous.Where ||
		self.Branch == previous.Branch || self.Session != "" && self.Run == previous.Run) {
		return false
	}
	return self.After != "" && self.After == previous.Thread && self.Thread != previous.Thread && self.Session == previous.Session &&
		self.Remote == previous.Remote && self.Target == previous.Target && self.Base == previous.Base && self.Version != previous.Version && self.Update &&
		previous.Practice == ThreadFinishMerge && self.Practice == ThreadFinishMerge
}

// Whether the step takes up a branch that one of before did. A branch's own uncommitted files after its commits are
// another step of it, and another enclave's branch of that name is another branch.
func (self ThreadFinishStep) repeats(before []ThreadFinishStep) bool {
	return slices.ContainsFunc(before, func(step ThreadFinishStep) bool {
		if step.Branch != self.Branch || strings.TrimRight(step.Repository, "/") != strings.TrimRight(self.Repository, "/") {
			return false
		}
		if !step.alone() || !self.alone() {
			return true
		}
		return step.Where == self.Where && (step.Tip != self.Tip || len(step.Commit) != 0 || len(self.Commit) == 0)
	})
}

// Check the plan's shape before a device builds or displays it. The owner and the current repository state are
// checked a second time when a decision arrives, before the run is given any authority.
func (self *ThreadFinishPlan) valid() bool {
	if self == nil || len(self.Items) == 0 {
		return false
	}
	seen := map[string]bool{}
	previous := map[string]ThreadFinishStep{}
	first := self.Items[0]
	for i, item := range self.Items {
		if seen[item.Thread] || !threadFinishId(item.Thread) || !threadFinishId(item.Version) ||
			!threadFinishId(item.Run) || !threadFinishText(item.Repository) || !threadFinishText(item.Where) || !threadFinishDestination(item.Destination) ||
			item.Session != "" && !threadFinishText(item.Session) ||
			(len(item.Commit) > 0) != (item.Content != "") || item.Content != "" && !threadFinishHex(item.Content, sha256.Size) ||
			!threadFinishRef(item.Branch) || !threadFinishRef(item.Target) || item.Branch == item.Target ||
			!threadFinishRef(item.Remote) || strings.Contains(item.Remote, "/") || len(item.Checks) == 0 ||
			(item.Practice != ThreadFinishPull && item.Practice != ThreadFinishMerge) ||
			!threadFinishHex(item.Tip, threadFinishOidByteCount) || !threadFinishHex(item.Base, threadFinishOidByteCount) {
			return false
		}
		seen[item.Thread] = true
		if item.After != "" && (self.Always || item.repeats(self.Items[:i]) || !item.follows(previous[item.lane()])) {
			return false
		}
		previous[item.lane()] = item
		if self.Always && (item.Repository != first.Repository || item.Destination != first.Destination || item.Remote != first.Remote || item.Target != first.Target || item.Practice != first.Practice) {
			return false
		}
		for _, name := range item.Commit {
			if !threadFinishText(name) || strings.HasPrefix(name, "/") || strings.Contains("/"+name+"/", "/../") || strings.ContainsAny(name, ":*?[") || strings.Contains(name, "\\") || strings.Contains("/"+name+"/", "/.git/") {
				return false
			}
		}
		for _, check := range item.Checks {
			if !threadFinishText(check) {
				return false
			}
		}
	}
	return true
}

// The sole command list the attached hook may match. Each argv is one command. A pull request's creation goes
// through the host connection, never through a shell string. Checks and conflict resolution get no extra allow.
func (self ThreadFinishStep) Commands() [][]string {
	var commands [][]string
	if self.Update {
		target := self.Base
		if self.After != "" {
			target = "refs/heads/" + self.Target
		}
		commands = append(commands, []string{"git", "merge", "--no-edit", target})
	}
	if len(self.Commit) != 0 {
		commands = append(commands, append([]string{"git", "add", "--"}, self.Commit...), []string{"git", "commit", "-m", "Finish " + self.Branch})
	}
	if self.Practice == ThreadFinishPull {
		return append(commands, []string{"git", "push", self.Remote, "HEAD:refs/heads/" + self.Branch})
	}
	return append(commands, []string{"git", "switch", self.Target}, []string{"git", "merge", "--no-ff", "--no-edit", self.Branch},
		[]string{"git", "push", self.Remote, "HEAD:refs/heads/" + self.Target})
}

// Produce the same preview at the daemon and the approver. Order matters within a repository.
func (self *ThreadFinishPlan) Lines() []string {
	lines := []string{}
	if self.Always {
		lines = append(lines, "Always finish work in "+self.Items[0].Repository+" by this practice until revoked")
	}
	previous := map[string]string{}
	for i, item := range self.Items {
		lines = append(lines, fmt.Sprintf("%d. %s  %s (%s)", i+1, item.Repository, item.Branch, item.Tip),
			"Run on "+item.Where, "Push destination "+item.Destination, "Target "+item.Target+" ("+item.Base+")")
		if item.After != "" {
			lines = append(lines, "Use only the verified merge of "+previous[item.After]+" into "+item.Target+" after its checks pass again")
		}
		previous[item.Thread] = item.Branch
		if item.Session != "" {
			lines = append(lines, "Session "+item.Session)
		}
		if item.Content != "" {
			lines = append(lines, "Reviewed content "+item.Content)
		}
		if len(item.Commit) == 0 {
			lines = append(lines, "No uncommitted files")
		} else {
			for _, path := range item.Commit {
				lines = append(lines, "Commit "+path)
			}
		}
		if item.Update {
			lines = append(lines, "Bring the branch up to date before checking it")
		} else {
			lines = append(lines, "Branch is up to date")
		}
		if item.Conflict {
			lines = append(lines, "Merge conflict to resolve before checking")
		} else {
			lines = append(lines, "No merge conflict found")
		}
		for _, check := range item.Checks {
			lines = append(lines, "Check "+check)
		}
		if item.Practice == ThreadFinishPull {
			lines = append(lines, "Push "+item.Branch+" to "+item.Remote+" and open a pull request into "+item.Target)
		} else {
			lines = append(lines, "Merge --no-ff into "+item.Target+", then push "+item.Remote)
		}
		for _, command := range item.Commands() {
			argv, _ := json.Marshal(command)
			lines = append(lines, string(argv))
		}
	}
	return lines
}

// Build the exact body, its digest and display fields from one immutable snapshot.
func (self *ThreadFinishPlan) deviceAction() (*protocol.DeviceActionFields, error) {
	if !self.valid() {
		return nil, ErrCanonicalActionInvalid
	}
	data, err := json.Marshal(self)
	if err != nil {
		return nil, err
	}
	body, err := CanonicalJson(data)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	title := "Finish open work"
	if self.Always {
		title = "Always finish work in this repository"
	}
	return &protocol.DeviceActionFields{Tool: ThreadFinishTool, Title: title, Target: hex.EncodeToString(digest[:]),
		Body: body, BodySha256: digest[:], Lines: self.Lines()}, nil
}

// Kind 32 has no automatic decision field. Both one-off and standing approval start with the person's action.
func NewThreadFinishAction(plan *ThreadFinishPlan) (*StoredCanonicalAction, error) {
	device, err := plan.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionThreadsFinish), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Refuse an unknown member, duplicate key, substituted explanation or noncanonical body at every reader.
func readThreadFinishAction(device *protocol.DeviceActionFields) (*ThreadFinishPlan, error) {
	plan := &ThreadFinishPlan{}
	if device == nil || json.Unmarshal(device.GetBody(), plan) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	expected, err := plan.deviceAction()
	if err != nil || expected.Title != device.GetTitle() || expected.Target != device.GetTarget() ||
		expected.Tool != device.GetTool() || !bytes.Equal(expected.Body, device.GetBody()) || !bytes.Equal(expected.BodySha256, device.GetBodySha256()) ||
		!slices.Equal(expected.Lines, device.GetLines()) || len(device.GetTaintReasons()) != 0 {
		return nil, ErrCanonicalActionInvalid
	}
	return plan, nil
}

// The explicit outward permission of a kind 29 schedule (QD-2072). Each source branch has one
// exact target. Run, program, current scope and separate template approval are checked at execution.
type ProgramStandingFinish struct {
	Repository  string `json:"repository"`
	Branch      string `json:"branch"`
	Target      string `json:"target"`
	Remote      string `json:"remote"`
	Destination string `json:"destination"`
	Practice    string `json:"practice"`
}

// Canonical order by source doubles as a duplicate guard. Two incompatible grants for one branch
// cannot be resolved by whichever an implementation encounters first.
func programStandingFinishOrder(a, b ProgramStandingFinish) int {
	if a.Repository != b.Repository {
		return strings.Compare(a.Repository, b.Repository)
	}
	return strings.Compare(a.Branch, b.Branch)
}

// A verified endpoint label may name a host and path. Reject embedded credentials, options, wildcards,
// query parameters and control characters rather than projecting a redacted or misleading scope.
func threadFinishDestination(s string) bool {
	if !threadFinishText(s) || strings.TrimSpace(s) != s || strings.ContainsAny(s, "@?#*[]{}\\%") || strings.HasPrefix(s, "-") {
		return false
	}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		if scheme != "ur" && scheme != "https" && scheme != "ssh" {
			return false
		}
		s = rest
	}
	for _, component := range strings.Split(s, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return strings.IndexFunc(s, unicode.IsSpace) < 0
}

// A grant is checked as strictly when it is rendered as it is when a run tries to act on it.
func (self ProgramStandingFinish) valid(settings *ProgramActionSettings) bool {
	for _, text := range []string{self.Repository, self.Branch, self.Target, self.Remote, self.Destination, self.Practice} {
		if programActionText("a Finish scope", text, settings, false, false) != nil || !threadFinishText(text) || strings.ContainsAny(text, "*?[]{}") {
			return false
		}
	}
	if self.Repository == "." || strings.HasSuffix(self.Repository, "/") || strings.Contains("/"+self.Repository+"/", "/../") || strings.Contains("/"+self.Repository+"/", "/./") {
		return false
	}
	return threadFinishRef(self.Branch) && threadFinishRef(self.Target) && self.Branch != self.Target &&
		threadFinishRef(self.Remote) && !strings.Contains(self.Remote, "/") && threadFinishDestination(self.Destination) &&
		(self.Practice == ThreadFinishMerge || self.Practice == ThreadFinishPull)
}

// The approval and widening diff use the same words for the same signed effect.
func (self ProgramStandingFinish) line() string {
	effect := "merge into " + self.Target + " and push"
	if self.Practice == ThreadFinishPull {
		effect = "update the pull request targeting " + self.Target
	}
	return fmt.Sprintf("Finish this program’s own branch %q in %q, %s via %q (%q)", self.Branch, self.Repository, effect, self.Remote, self.Destination)
}

// Membership in a signed scope alone cannot spend an approval. The scheduler must recheck live
// execution, ownership, branch evidence, template restrictions and taint for each proposed effect.
func (self *ProgramStandingApproval) IncludesThreadFinish(step ThreadFinishStep) bool {
	if self == nil || step.After != "" {
		return false
	}
	scope := ProgramStandingFinish{
		Repository: step.Repository, Branch: step.Branch, Target: step.Target,
		Remote: step.Remote, Destination: step.Destination, Practice: step.Practice,
	}
	return scope.valid(DefaultProgramActionSettings()) && slices.Contains(self.Scope.FinishThreads, scope)
}
