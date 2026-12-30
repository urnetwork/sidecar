//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// Where each attached harness keeps its own copies of a session, and how it writes them (DESIGN-COMPUTE §37.13's stores
// row; research_notes/Redaction and human-only input/findings.md, section 4.3):
//
//	Claude Code   projects/<project>/<session>.jsonl, its superseded and orphaned copies beside it,
//	              <session>/subagents/*.jsonl and <session>/tool-results/*; file-history/<session>/*; paste-cache/*;
//	              debug/<session>.txt; shell-snapshots/*; history.jsonl; plugins' databases
//	Codex         sessions/**/rollout-*-<session>.jsonl and archived_sessions/*; history.jsonl;
//	              shell_snapshots/<session>*; log/*; its databases
//
// A home is known only from a hook of an attached session that named its transcript there: nothing looks in a harness's
// usual folder by itself, so a harness that was never attached is never read. Within a home only the places above are
// read: never a credentials file, a setting or a plugin's code.
//
// A version is known where this release pins the harness at the same major version (harness_attached_paths.json), the
// rule an unlisted release's hooks go by. A file of any other version is named and never changed.

package sidecar

import (
	"bytes"
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// How a store's bytes are read and written.
type scrubStoreFormat int

const (
	// one JSON object a line, in the harness's own shape
	scrubStoreFormatLines scrubStoreFormat = iota
	// plain text, or one JSON document of whatever wrote it
	scrubStoreFormatText
	// one JSON document in the harness's own shape
	scrubStoreFormatDocument
	// searched, and never written
	scrubStoreFormatDatabase
	scrubStoreFormatUnknown
)

// When a store may be rewritten while its harness runs.
type scrubStoreHold int

const (
	// it belongs to the session its path names, which writes it while it is open
	scrubStoreHoldSession scrubStoreHold = iota
	// every session of the home reads it while it is open
	scrubStoreHoldHome
	// each session opens it, writes and closes it again, or it is written once
	scrubStoreHoldMoment
)

// One file, as its harness's layout reads its path.
type scrubStorePlace struct {
	kind   string
	format scrubStoreFormat
	hold   scrubStoreHold
	// the part of its path that names its session, under scrubStoreHoldSession
	session string
}

// One harness's own files.
type scrubStoreLayout struct {
	// the harness as `ur hook` and the release's pins name it
	harness string
	shape   *scrubStoreShape
	// the places under a home to read, a folder or a file each
	roots []string
	// places read for databases alone, by whether to look below them
	databaseRoots map[string]bool
	// what the file at a slash path under the home is, false for one that is no store
	place func(name string) (scrubStorePlace, bool)
	// the home of a session's transcript, empty where the path is not one this harness writes for the session
	home func(transcript string, sessionId string) string
	// whether a session's id is the one a store's path names
	names func(named string, sessionId string) bool
}

// The harnesses whose files this release reads.
var scrubStoreLayouts = map[string]*scrubStoreLayout{
	"claude": {
		harness: "claude",
		shape: &scrubStoreShape{
			leftNames: scrubStoreNames(`type subtype role uuid parentUuid logicalParentUuid leafUuid messageId requestId id
				sessionId session_id bridgeSessionId promptId agentId agentType parentToolUseID toolUseID tool_use_id
				sourceToolAssistantUUID sourceToolUseID backgroundTaskId taskId timestamp version userType entrypoint
				permissionMode mode level operation status model effort stop_reason stop_sequence media_type slug
				cwd originalCwd project projectPath gitBranch originalBranch worktreeBranch worktreePath name
				filePath filename backupFileName rawOutputPath persistedOutputPath outputFile planFilePath
				contentHash data`),
			leftTrees:      scrubStoreNames("usage trackedFileBackups"),
			freeNames:      scrubStoreNames("input structuredContent mcpMeta"),
			sealNames:      scrubStoreNames("signature"),
			reasoningNames: scrubStoreNames("thinking"),
			version: func(line []byte) string {
				if !bytes.Contains(line, []byte(`"version"`)) {
					return ""
				}
				head := struct {
					Version json.RawMessage `json:"version"`
				}{}
				version := ""
				if json.Unmarshal(line, &head) != nil || json.Unmarshal(head.Version, &version) != nil {
					return ""
				}
				return version
			},
		},
		roots:         []string{"projects", "history.jsonl", "file-history", "paste-cache", "debug", "shell-snapshots"},
		databaseRoots: map[string]bool{".": false, "plugins": true},
		place:         scrubStoreClaudePlace,
		home: func(transcript string, sessionId string) string {
			projects := filepath.Dir(filepath.Dir(transcript))
			if filepath.Base(transcript) != sessionId+".jsonl" || filepath.Base(projects) != "projects" {
				return ""
			}
			return filepath.Dir(projects)
		},
		names: func(named string, sessionId string) bool { return named == sessionId },
	},
	"codex": {
		harness: "codex",
		shape: &scrubStoreShape{
			leftNames: scrubStoreNames(`type role id session_id forked_from_id parent_thread_id call_id turn_id process_id
				item_id thread_id trace_id timestamp cwd workdir workspace_roots originator cli_version source
				thread_source model model_provider status phase name namespace approval_policy approvals_reviewer
				effort personality commit_hash branch repository_url path reason_code image_url`),
			leftStrings:    scrubStoreNames("summary"),
			leftTrees:      scrubStoreNames("sandbox_policy permission_profile rate_limits info"),
			freeNames:      scrubStoreNames("arguments input output env structured_content"),
			sealNames:      scrubStoreNames("encrypted_content"),
			reasoningNames: scrubStoreNames("summary content"),
			version: func(line []byte) string {
				if !bytes.Contains(line, []byte(`"cli_version"`)) {
					return ""
				}
				head := struct {
					Type    string `json:"type"`
					Payload struct {
						Version string `json:"cli_version"`
					} `json:"payload"`
				}{}
				if json.Unmarshal(line, &head) != nil || head.Type != "session_meta" {
					return ""
				}
				return head.Payload.Version
			},
		},
		roots:         []string{"sessions", "archived_sessions", "history.jsonl", "shell_snapshots", "log"},
		databaseRoots: map[string]bool{".": false, "plugins": true},
		place:         scrubStoreCodexPlace,
		home: func(transcript string, sessionId string) string {
			if name := filepath.Base(transcript); !strings.HasPrefix(name, "rollout-") || !strings.HasSuffix(name, sessionId+".jsonl") {
				return ""
			}
			// sessions/<year>/<month>/<day>/, or straight under it
			folder := filepath.Dir(transcript)
			for range 4 {
				if filepath.Base(folder) == "sessions" {
					return filepath.Dir(folder)
				}
				folder = filepath.Dir(folder)
			}
			return ""
		},
		names: strings.Contains,
	},
}

// Claude Code's files, by their paths under its home.
func scrubStoreClaudePlace(name string) (scrubStorePlace, bool) {
	parts := strings.Split(name, "/")
	base := parts[len(parts)-1]
	switch {
	case name == "history.jsonl":
		return scrubStorePlace{kind: RedactionStoreHistory, format: scrubStoreFormatLines, hold: scrubStoreHoldMoment}, true
	case parts[0] == "file-history" && 3 <= len(parts):
		return scrubStorePlace{kind: RedactionStoreSnapshot, format: scrubStoreFormatText, session: parts[1]}, true
	case parts[0] == "paste-cache":
		return scrubStorePlace{kind: RedactionStorePaste, format: scrubStoreFormatText, hold: scrubStoreHoldMoment}, true
	case parts[0] == "debug":
		return scrubStorePlace{kind: RedactionStoreDebug, format: scrubStoreFormatText, session: strings.TrimSuffix(base, path.Ext(base))}, true
	case parts[0] == "shell-snapshots":
		return scrubStorePlace{kind: RedactionStoreShellSnapshot, format: scrubStoreFormatText, hold: scrubStoreHoldHome}, true
	case parts[0] != "projects" || len(parts) < 3:
		return scrubStorePlace{}, false
	}
	place := scrubStorePlace{kind: RedactionStoreOther, format: scrubStoreFormatUnknown, session: parts[2]}
	session, _, lines := strings.Cut(base, ".jsonl")
	switch {
	case len(parts) == 3 && lines:
		// a superseded or an orphaned copy has more after the ending
		place.kind, place.format, place.session = RedactionStoreTranscript, scrubStoreFormatLines, session
		if strings.HasPrefix(base, "agent-") {
			place.kind = RedactionStoreSubagent
		}
	case slices.Contains(parts[3:], "subagents") && lines:
		place.kind, place.format = RedactionStoreSubagent, scrubStoreFormatLines
	case slices.Contains(parts[3:], "subagents") && strings.HasSuffix(base, ".meta.json"):
		place.kind, place.format = RedactionStoreSubagent, scrubStoreFormatDocument
	case 4 <= len(parts) && slices.Contains(parts[3:len(parts)-1], "tool-results"):
		place.kind, place.format = RedactionStoreSpill, scrubStoreFormatText
	}
	return place, true
}

// Codex's files, by their paths under its home.
func scrubStoreCodexPlace(name string) (scrubStorePlace, bool) {
	parts := strings.Split(name, "/")
	base := parts[len(parts)-1]
	switch parts[0] {
	case "history.jsonl":
		return scrubStorePlace{kind: RedactionStoreHistory, format: scrubStoreFormatLines, hold: scrubStoreHoldMoment}, true
	case "sessions", "archived_sessions":
		place := scrubStorePlace{kind: RedactionStoreTranscript, format: scrubStoreFormatLines, session: base}
		if !strings.HasSuffix(base, ".jsonl") {
			// a compressed rollout among them, which no search reads into
			place.kind, place.format = RedactionStoreOther, scrubStoreFormatUnknown
		}
		return place, true
	case "shell_snapshots":
		return scrubStorePlace{kind: RedactionStoreShellSnapshot, format: scrubStoreFormatText, session: base}, true
	case "log":
		return scrubStorePlace{kind: RedactionStoreDebug, format: scrubStoreFormatText, hold: scrubStoreHoldHome}, true
	}
	return scrubStorePlace{}, false
}

// The endings of a database's files.
var scrubStoreDatabaseEndings = []string{".db", ".sqlite", ".sqlite3", ".db-wal", ".sqlite-wal", ".sqlite3-wal"}

// Whether a file's name is a database's.
func scrubStoreIsDatabase(name string) bool {
	return slices.ContainsFunc(scrubStoreDatabaseEndings, func(ending string) bool { return strings.HasSuffix(name, ending) })
}

// Whether a file's content is packed, so a value in it is not found by reading it.
func scrubStoreIsPacked(name string) bool {
	return slices.Contains([]string{".zst", ".gz", ".xz", ".zip"}, path.Ext(name))
}

// Whether this release pins binary at version's major version, so it knows how that version writes its files.
func (self *attachedPathManifest) knownRelease(binary string, version string) bool {
	if !attachedVersion(version) {
		return false
	}
	family, _, _ := strings.Cut(version, ".")
	return slices.ContainsFunc(self.Paths, func(row *attachedPath) bool {
		return row.Binary == binary && strings.HasPrefix(row.Version, family+".")
	})
}
