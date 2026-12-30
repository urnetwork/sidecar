//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Where a session's text had already gone when the capture saw it (DESIGN-COMPUTE §37.10, §37.13; D-SCRUB-7), noted on
// the person's redaction list, whose question and caveats name it:
//
//	model  what the session read, wrote or was asked, which its harness's own model has read before a hook or the
//	       transcript comes here; not for a session behind the network's gateway, whose calls name their own model
//	push   what a commit of the run holds, once a shell call of the run pushed to a remote outside EVS, by git's own
//	       words of the refs it moved. The commit is read in the run's worktree, where a scan finds it, for the files
//	       the run left a listed value in. Nothing asks the remote anything
//	copy   what the harness's vendor keeps of the session: each Copilot CLI session, which syncs to the person's
//	       GitHub account unless they turned it off, which nothing here sees, so its caveat says may; a Claude Code
//	       session under Remote Control, once its transcript says so; and one sent with /feedback, which the person
//	       may still have left at its last question. A transcript that doesn't say so is not named
//
// What a run left where is kept in memory alone: after a daemon's restart a push names only what is committed since.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// Who had the run's text as written before a hook or its transcript brought it here: the harness's own model, and its
// vendor where that keeps the session. The run's lock is held.
func (self *Ingest) readersWithLock(run *ingestRun) []*sidecar.RedactionSentTo {
	if run.state.Harness == "" {
		return nil
	}
	readers := []*sidecar.RedactionSentTo{}
	if sync := self.vendorSyncWithLock(run); sync != nil {
		// the harness syncs its own session, whoever answers its model calls
		readers = append(readers, sync)
	}
	if gateway, ok := run.network.(ingestGatewayNetwork); ok && gateway.SessionGatewayRecorded(run.runId) {
		return readers
	}
	return append(readers, sidecar.RedactionSentToOwnModel(run.state.Harness, run.runId, self.clock.Now().UnixMilli()))
}

// The copy the harness's vendor keeps of the run's session as it goes, nil where none is known.
func (self *Ingest) vendorSyncWithLock(run *ingestRun) *sidecar.RedactionSentTo {
	possible := run.state.Harness == "copilot"
	if !possible && !run.state.Synced {
		return nil
	}
	return sidecar.RedactionSentToVendor(sidecar.RedactionSentToSync, run.state.Harness, run.runId, self.clock.Now().UnixMilli(), possible)
}

// Notes what whole transcript lines say the harness's vendor was sent of the session.
func (self *Ingest) noteVendorCopiesWithLock(run *ingestRun, redactor *sidecar.Redactor, lines []byte) {
	if run.state.Harness != "claude" {
		return
	}
	synced, feedback := ingestClaudeVendorCopies(lines)
	if synced && !run.state.Synced {
		run.state.Synced, run.dirty = true, true
		redactor.NoteRunSent(run.runId, self.vendorSyncWithLock(run))
	}
	if feedback {
		redactor.NoteRunSent(run.runId, sidecar.RedactionSentToVendor(sidecar.RedactionSentToFeedback, run.state.Harness, run.runId, self.clock.Now().UnixMilli(), true))
	}
}

// The commands that send Claude Code's session with the person's feedback, as its transcript names a command.
var ingestClaudeFeedbackCommands = []string{"<command-name>/feedback</command-name>", "<command-name>/bug</command-name>"}

// Whether lines of Claude Code's transcript say that Remote Control was on, and that the feedback command ran: the
// harness's own lines alone, never what a tool printed.
func ingestClaudeVendorCopies(lines []byte) (synced bool, feedback bool) {
	for line := range bytes.Lines(lines) {
		if !bytes.Contains(line, []byte("bridge")) && !bytes.Contains(line, []byte("command-name")) {
			continue
		}
		entry := struct {
			Type    string          `json:"type"`
			Subtype string          `json:"subtype"`
			Content json.RawMessage `json:"content"`
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}{}
		if json.Unmarshal(line, &entry) != nil {
			continue
		}
		synced = synced || entry.Type == "bridge-session" || entry.Type == "system" && entry.Subtype == "bridge_status"
		content := entry.Message.Content
		if entry.Type == "system" && entry.Subtype == "local_command" {
			content = entry.Content
		} else if entry.Type != "user" {
			continue
		}
		// a command's own line is one string; a tool's output is a list
		command := ""
		if json.Unmarshal(content, &command) == nil {
			feedback = feedback || slices.ContainsFunc(ingestClaudeFeedbackCommands, func(name string) bool { return strings.HasPrefix(strings.TrimSpace(command), name) })
		}
	}
	return synced, feedback
}

// Keeps that the run left a value of the person's list in a file, whose commits are read for it.
func (self *Ingest) noteListedFileWithLock(run *ingestRun, redactor *sidecar.Redactor, change *RestoreChange) {
	if run.listedFiles[change.Path] || self.settings.ChangePathCount <= len(run.listedFiles) || len(redactor.ListedIn(change.AfterBytes)) == 0 {
		return
	}
	if run.listedFiles == nil {
		run.listedFiles = map[string]bool{}
	}
	run.listedFiles[change.Path] = true
}

// Reads the run's new commits for the listed values the run left in its files. A file past FileByteCount is not read.
func (self *Ingest) noteCommitsWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, point *RestorePoint, commits []string) {
	if self.restore == nil || point == nil || len(run.listedFiles) == 0 {
		return
	}
	root := point.Root()
	if root == "" {
		return
	}
	for _, commit := range commits {
		for path := range run.listedFiles {
			object := commit + ":" + filepath.ToSlash(path)
			size, err := self.restore.runGit(ctx, root, "cat-file", "-s", object)
			if err != nil {
				// the commit does not hold the file
				continue
			}
			if byteCount, err := strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64); err != nil || self.settings.FileByteCount < byteCount {
				continue
			}
			content, err := self.restore.runGit(ctx, root, "cat-file", "blob", object)
			if err != nil {
				continue
			}
			for _, entryId := range redactor.ListedIn(content) {
				if !slices.Contains(run.committedEntryIds, entryId) {
					run.committedEntryIds = append(run.committedEntryIds, entryId)
				}
			}
		}
	}
}

// Notes where a finished shell call pushed what the run committed.
func (self *Ingest) notePushWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	if event.Kind != HookEventPostToolUse || event.ToolKind != HookToolShell || len(run.committedEntryIds) == 0 {
		return
	}
	input, output := ingestToolInputOutput(event, payload)
	for _, remote := range ingestPushedRemotes(input, output) {
		runId := run.runId
		redactor.NoteSent(run.committedEntryIds, &sidecar.RedactionSentTo{
			Kind: sidecar.RedactionSentToPush, Provider: self.redactFieldWithLock(ctx, run, redactor, remote, self.settings.ProjectByteCount),
			RunId: &runId, AtMs: self.clock.Now().UnixMilli(),
		})
	}
}

var (
	// a command that runs git push, with whatever options stand between
	ingestPushCommand = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\bgit\b[^\n;|&]*\bpush\b`) })
	// git's line for a ref it moved or made: a rejected, deleted or unchanged one starts with !, - or =
	ingestPushedRef = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^ [ *+] \S.* -> \S`) })
	// ssh's short form of a remote: user@host:path
	ingestSshRemote = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[^/@:]+@([^/:]+):(.+)$`) })
)

// The remotes outside EVS a shell call pushed a ref to, each as a person names it, github.com/acme/app: from the lines git
// prints, "To <remote>" and then one a ref. None for a call that names no git push.
func ingestPushedRemotes(input []byte, output []byte) []string {
	if !slices.ContainsFunc(ingestStrings(input), ingestPushCommand().MatchString) {
		return nil
	}
	remotes := []string{}
	for _, text := range ingestStrings(output) {
		remote := ""
		for line := range strings.Lines(text) {
			line = strings.TrimRight(line, "\r\n")
			if to, found := strings.CutPrefix(line, "To "); found {
				remote = ingestRemoteName(strings.TrimSpace(to))
			} else if remote != "" && ingestPushedRef().MatchString(line) && !slices.Contains(remotes, remote) {
				remotes = append(remotes, remote)
			}
		}
	}
	return remotes
}

// A remote by its host and path, without its scheme, its login or .git; empty for a remote of EVS or a folder.
func ingestRemoteName(remote string) string {
	host, path := "", ""
	if match := ingestSshRemote().FindStringSubmatch(remote); match != nil {
		host, path = match[1], match[2]
	} else if parsed, err := url.Parse(remote); err == nil && slices.Contains([]string{"http", "https", "ssh", "git"}, parsed.Scheme) {
		host, path = parsed.Hostname(), parsed.Path
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return ""
	}
	return host + "/" + path
}

// Every string in raw, a hook's JSON or its plain text.
func ingestStrings(raw []byte) []string {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return []string{string(raw)}
	}
	texts := []string{}
	pending := []any{value}
	for len(pending) != 0 {
		next := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch held := next.(type) {
		case string:
			texts = append(texts, held)
		case []any:
			// an argument list reads as one command
			words := []string{}
			for _, item := range held {
				if word, ok := item.(string); ok {
					words = append(words, word)
				} else {
					pending = append(pending, item)
				}
			}
			texts = append(texts, strings.Join(words, " "))
		case map[string]any:
			for _, item := range held {
				pending = append(pending, item)
			}
		}
	}
	return texts
}
