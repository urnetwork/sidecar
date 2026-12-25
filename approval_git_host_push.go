//go:build !ios_extension

// A push to an outside git host as the person approves it (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision
// 1146). It is written down whole before anything leaves: the repository, one branch or a set of tags, for each the
// commit the host has there and the new one, and what that changes. The person approves exactly this record
// (approval_git_host.go), and exactly this is sent (git_host_send.go).
//
// The words a person reads come from this record alone, on whichever device they answer. What happens is said first and
// in plain words. A commit's subject and a branch's name are an agent's text: bounded, on one line, and never the words
// that say what happens.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A push that isn't one branch or a set of tags, or whose record doesn't hold.
var ErrGitHostPushInvalid = errors.New("git: not a push this app can make")

const (
	gitHostBranchPrefix = "refs/heads/"
	gitHostTagPrefix    = "refs/tags/"
)

// A commit as a card names it.
type GitHostCommit struct {
	Oid string `json:"oid"`
	// The first line of its message, bounded.
	Subject string `json:"subject"`
}

// One ref's update.
type GitHostRefUpdate struct {
	// refs/heads/<branch> or refs/tags/<tag>.
	Ref string `json:"ref"`
	// The commits the ref stands at on the host and is moved to, in hex; "" for no ref.
	Old string `json:"old,omitempty"`
	New string `json:"new,omitempty"`
	// The commits the ref gets, the newest first and at most the settings' count of them, with their number.
	Commits     []GitHostCommit `json:"commits,omitempty"`
	CommitCount int             `json:"commit_count,omitempty"`
	// Where the count is larger, the SHA-256 over the oids of the commits it doesn't list, so the approval is of them too.
	RestSha256 string `json:"rest_sha256,omitempty"`
	// The commits the ref no longer has afterwards, at least so many where ReplacedMore is set.
	ReplacedCount int  `json:"replaced_count,omitempty"`
	ReplacedMore  bool `json:"replaced_more,omitempty"`
}

// A push, whole.
type GitHostPush struct {
	// The repository, by its name (GitHostAddress.Name).
	Repository string `json:"repository"`
	// One branch's update, or a set of tags'.
	Updates []GitHostRefUpdate `json:"updates"`
	// The changed files that tell the host what to run (gitHostRuns), in order, and how many more there are.
	Runs     []string `json:"runs,omitempty"`
	RunsMore int      `json:"runs_more,omitempty"`
	// The other outside repositories the session has read, in order.
	AlsoRead []string `json:"also_read,omitempty"`
	// How often the session has had an answer to exactly this push before: each push has its own, also after one that
	// was cut off.
	Attempt int `json:"attempt,omitempty"`
}

// Whether a changed file tells a host what to run.
func gitHostRuns(name string) bool {
	switch directory, file := path.Split(name); {
	case strings.HasPrefix(name, ".github/workflows/"), strings.HasPrefix(name, ".github/actions/"), strings.HasPrefix(name, ".gitlab/"),
		strings.HasPrefix(name, ".gitea/workflows/"), strings.HasPrefix(name, ".forgejo/workflows/"), strings.HasPrefix(name, ".circleci/"),
		strings.HasPrefix(name, ".buildkite/"), strings.HasPrefix(name, ".woodpecker/"):
		return true
	case directory != "":
		return file == "action.yml" || file == "action.yaml"
	default:
		return slices.Contains([]string{
			".gitlab-ci.yml", "bitbucket-pipelines.yml", ".travis.yml", ".drone.yml", ".woodpecker.yml", ".woodpecker.yaml", ".cirrus.yml",
			"azure-pipelines.yml", "Jenkinsfile", "appveyor.yml", ".appveyor.yml", "action.yml", "action.yaml",
		}, file)
	}
}

// Whether text may stand on a card's line: something to read, no control character, and none that turns, hides or
// joins letters.
func gitHostLineValid(text string, byteCount int) bool {
	return len(text) <= byteCount && utf8.ValidString(text) && strings.TrimSpace(text) != "" &&
		!strings.ContainsFunc(text, func(c rune) bool { return unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) })
}

// An agent's text as one line of a card.
func gitHostLine(text string, byteCount int) string {
	line, _, _ := strings.Cut(strings.TrimSpace(strings.ToValidUTF8(text, "?")), "\n")
	line = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return c
	}, line)
	if byteCount < len(line) {
		cut := byteCount - len("...")
		for 0 < cut && !utf8.RuneStart(line[cut]) {
			cut -= 1
		}
		line = line[:cut] + "..."
	}
	if strings.TrimSpace(line) == "" {
		return "(no message)"
	}
	return line
}

// Whether the record holds: see the file header.
func (self *GitHostPush) check(settings *GitHostSettings) error {
	refused := func(what string) error {
		return fmt.Errorf("%w: %s", ErrGitHostPushInvalid, what)
	}
	if self == nil || !gitHostNameHolds(self.Repository, settings) {
		return refused("its repository")
	}
	if len(self.Updates) == 0 || settings.PushRefCount < len(self.Updates) {
		return refused("the number of its refs")
	}
	seen := map[string]bool{}
	for _, update := range self.Updates {
		name, branch := strings.CutPrefix(update.Ref, gitHostBranchPrefix)
		tag := false
		if !branch {
			name, tag = strings.CutPrefix(update.Ref, gitHostTagPrefix)
		}
		if seen[update.Ref] || !branch && !tag || branch && len(self.Updates) != 1 || !threadFinishRef(name) || !gitHostLineValid(update.Ref, settings.PushLineByteCount) {
			return refused("a ref that is neither its one branch nor a tag")
		}
		seen[update.Ref] = true
		oldOid, oldErr := gitHostUpdateOid(update.Old)
		newOid, newErr := gitHostUpdateOid(update.New)
		if oldErr != nil || newErr != nil || oldOid == nil && newOid == nil || update.Old == update.New {
			return refused("a ref's commits")
		}
		if update.CommitCount < len(update.Commits) || settings.PushCommitCount < len(update.Commits) || update.ReplacedCount < 0 ||
			len(update.Commits) < min(update.CommitCount, settings.PushCommitCount) ||
			newOid == nil && (0 < update.CommitCount || 0 < update.ReplacedCount) || oldOid == nil && 0 < update.ReplacedCount ||
			update.ReplacedMore && update.ReplacedCount == 0 ||
			(len(update.Commits) < update.CommitCount) != (update.RestSha256 != "") || update.RestSha256 != "" && !gitHostSha256Valid(update.RestSha256) {
			return refused("a ref's changes")
		}
		for _, commit := range update.Commits {
			if oid, err := gitHostUpdateOid(commit.Oid); err != nil || oid == nil || !gitHostLineValid(commit.Subject, settings.PushLineByteCount) {
				return refused("a commit")
			}
		}
	}
	if settings.PushFileCount < len(self.Runs) || self.RunsMore < 0 || 0 < self.RunsMore && len(self.Runs) < settings.PushFileCount ||
		!slices.IsSorted(self.Runs) {
		return refused("its files")
	}
	for _, name := range self.Runs {
		if !gitHostLineValid(name, settings.PushLineByteCount) {
			return refused("its files")
		}
	}
	if !gitHostAlsoReadHolds(self.AlsoRead, self.Repository, settings) {
		return refused("the repositories the session read")
	}
	if self.Attempt < 0 || settings.PushAttemptCount <= self.Attempt {
		return refused("the number of its attempts")
	}
	return nil
}

// Whether text is a SHA-256 in lowercase hex.
func gitHostSha256Valid(text string) bool {
	digest, err := hex.DecodeString(text)
	return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == text
}

// Whether names are other repositories than repository, each once and in order.
func gitHostAlsoReadHolds(names []string, repository string, settings *GitHostSettings) bool {
	for at, name := range names {
		if name == repository || !gitHostNameHolds(name, settings) || 0 < at && name <= names[at-1] {
			return false
		}
	}
	return true
}

// The lines that name what else a session has read.
func gitHostAlsoReadLines(names []string) []string {
	lines := []string{}
	for _, name := range names {
		lines = append(lines, "This session has also read "+name)
	}
	return lines
}

// An oid of a record: nil for "".
func gitHostUpdateOid(text string) (*EvsGitOid, error) {
	if text == "" {
		return nil, nil
	}
	oid, err := evsGitOidDecodeHex([]byte(text))
	if err != nil || oid.String() != text || oid == (EvsGitOid{}) {
		return nil, ErrGitHostPushInvalid
	}
	return &oid, nil
}

// "1 commit", "3 commits".
func gitHostCount(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(count) + " " + noun + "s"
}

// The first digits of an oid in hex, as a card shows one.
func gitHostShort(oid string) string {
	return oid[:min(len(oid), 12)]
}

// What one update does, first in plain words, then its commits.
func (self *GitHostRefUpdate) lines() []string {
	name, branch := strings.CutPrefix(self.Ref, gitHostBranchPrefix)
	kind := "branch"
	if !branch {
		name, kind = strings.TrimPrefix(self.Ref, gitHostTagPrefix), "tag"
	}
	lines := []string{}
	replaced := gitHostCount(self.ReplacedCount, "commit")
	if self.ReplacedMore {
		replaced = "at least " + replaced
	}
	switch {
	case self.New == "":
		return append(lines, "Deletes the "+kind+" "+name, "It is at "+gitHostShort(self.Old)+" now")
	case self.Old == "":
		lines = append(lines, "New "+kind+" "+name+" at "+gitHostShort(self.New))
	case kind == "tag":
		lines = append(lines, "Moves the tag "+name+" from "+gitHostShort(self.Old)+" to "+gitHostShort(self.New))
	case 0 < self.ReplacedCount:
		lines = append(lines, "Replaces "+replaced+" on "+name, "From "+gitHostShort(self.Old)+" to "+gitHostShort(self.New))
	default:
		lines = append(lines, "Branch "+name, "From "+gitHostShort(self.Old)+" to "+gitHostShort(self.New))
	}
	if quoted := strconv.QuoteToASCII(name); quoted != `"`+name+`"` {
		lines = append(lines, "The name in plain letters: "+quoted)
	}
	if 0 < self.CommitCount {
		lines = append(lines, gitHostCount(self.CommitCount, "new commit"))
	}
	for _, commit := range self.Commits {
		lines = append(lines, gitHostShort(commit.Oid)+" "+commit.Subject)
	}
	if more := self.CommitCount - len(self.Commits); 0 < more {
		lines = append(lines, "and "+gitHostCount(more, "older commit"))
	}
	return lines
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *GitHostPush) Lines() []string {
	lines := []string{"Repository " + self.Repository}
	for _, update := range self.Updates {
		lines = append(lines, update.lines()...)
	}
	if 0 < len(self.Runs) {
		runs := strings.Join(self.Runs, ", ")
		if 0 < self.RunsMore {
			runs += " and " + gitHostCount(self.RunsMore, "more file")
		}
		lines = append(lines, "Changes what the host runs: "+runs)
	}
	if 0 < self.Attempt {
		lines = append(lines, "This session has asked for this same push before")
	}
	return append(lines, gitHostAlsoReadLines(self.AlsoRead)...)
}
