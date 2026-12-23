//go:build !ios_extension && !sidecar_http

// §7.12's per-path live conformance gate. The signed release carries these
// bytes. The check package compares each open or passing pin with §18's
// ledger. There is no configuration override or runtime path registration.
//
// The same bytes name the harnesses this release offers at all. Claude Code,
// Codex, Grok Build and Antigravity offer at launch; Gemini CLI and Copilot
// CLI follow version 1, even after a live pass (CO-145, QD-1651).

package sidecar

import (
	_ "embed"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
)

//go:embed harness_attached_paths.json
var attachedRelease []byte

// A release pin for one documented path. Commit identifies the latest live
// pass recorded against that exact binary, version and path in the ledger.
type attachedPath struct {
	Binary  string `json:"binary"`
	Version string `json:"version"`
	Path    string `json:"path"`
	State   string `json:"state"`
	Peer    string `json:"peer"`
	Commit  string `json:"commit,omitempty"`
}

// A malformed manifest disables all paths. Each pin must account for every
// path, including those intentionally unavailable.
type attachedPathManifest struct {
	V int `json:"v"`
	// The harnesses whose sessions this release offers. A pass alone opens no
	// path of another one.
	Launch []string        `json:"launch"`
	Paths  []*attachedPath `json:"paths"`
}

// The order is part of the client, so a manifest cannot add a new interface
// or promote a fallback above a working primary.
func attachedPaths(binary string) []string {
	switch binary {
	case "claude":
		return []string{"channel", "mod", "hook"}
	case "codex":
		return []string{"app-server", "queue", "hook"}
	case "agy":
		return []string{"sidecar", "pull", "hook"}
	case "copilot":
		return []string{"notification", "hook"}
	case "grok":
		return []string{"monitor", "hook"}
	case "gemini":
		return []string{"hook"}
	}
	return nil
}

// The way a further session of a busy harness is started and driven (§34.11's
// new), a release row of its own: no task reaches an open session by it.
const AttachedNewSessionPath = "new-session"

// The harnesses whose vendors document a way to start another session under the
// person's own login: Codex's app-server, Claude Code's, Antigravity's and
// Gemini CLI's headless modes. The others' runs queue.
func attachedStartsSessions(binary string) bool {
	return slices.Contains([]string{"codex", "claude", "agy", "gemini"}, binary)
}

// Every path a pinned release accounts for.
func attachedReleasePaths(binary string) []string {
	paths := attachedPaths(binary)
	if attachedStartsSessions(binary) {
		paths = append(paths, AttachedNewSessionPath)
	}
	return paths
}

// An explicit release version. Unknown versions with no reliable major
// version cannot inherit a fallback from a pinned build.
func attachedVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

// Count once per pinned group. The exact peer spelling also excludes
// accidental reuse of another harness's successful conformance row.
func parseAttachedPaths(data []byte) (*attachedPathManifest, error) {
	manifest := &attachedPathManifest{}
	if jsonv2.Unmarshal(data, manifest, jsonv2.RejectUnknownMembers(true)) != nil || manifest.V != 1 || len(manifest.Launch) == 0 || len(manifest.Paths) == 0 {
		return nil, errAttachedSession
	}
	for index, binary := range manifest.Launch {
		if attachedPaths(binary) == nil || slices.Contains(manifest.Launch[:index], binary) {
			return nil, errAttachedSession
		}
	}
	pins := map[string]int{}
	peers := map[string]bool{}
	for _, row := range manifest.Paths {
		if row == nil || !attachedVersion(row.Version) || !slices.Contains(attachedReleasePaths(row.Binary), row.Path) {
			return nil, errAttachedSession
		}
		pin := row.Binary + " " + row.Version
		if row.Peer != pin+" "+row.Path || peers[row.Peer] {
			return nil, errAttachedSession
		}
		switch row.State {
		case "open", "fail":
			if row.Commit != "" {
				return nil, errAttachedSession
			}
		case "pass":
			if len(row.Commit) != 40 || strings.Trim(row.Commit, "0123456789abcdef") != "" || strings.Trim(row.Commit, "0") == "" {
				return nil, errAttachedSession
			}
		default:
			return nil, errAttachedSession
		}
		peers[row.Peer] = true
		pins[pin] += 1
	}
	for pin, count := range pins {
		binary, _, _ := strings.Cut(pin, " ")
		if count != len(attachedReleasePaths(binary)) {
			return nil, errAttachedSession
		}
	}
	return manifest, nil
}

// Only a harness this release launches with has any path. An unlisted
// release inherits only a stable path or a hook, on the same
// major version and only if every pin for that family passed it. Never
// inherit a preview, experimental path or undocumented 2.x Grok interface.
func (self *attachedPathManifest) enabled(binary string, version string, path string) bool {
	if !slices.Contains(self.Launch, binary) || !attachedVersion(version) || !slices.Contains(attachedReleasePaths(binary), path) ||
		binary == "grok" && !strings.HasPrefix(version, "1.") {
		return false
	}
	family, _, _ := strings.Cut(version, ".")
	inherited := false
	blocked := false
	for _, row := range self.Paths {
		if row.Binary != binary || row.Path != path {
			continue
		}
		if row.Version == version {
			return row.State == "pass"
		}
		if strings.HasPrefix(row.Version, family+".") {
			inherited = true
			blocked = blocked || row.State != "pass"
		}
	}
	return inherited && !blocked && (path == "hook" || binary == "codex" && path == "queue")
}

// Pick the first live path the session actually supports. The caller supplies
// local capabilities, never values from the requesting task.
func (self *attachedPathManifest) selectPath(binary string, version string, available []string) string {
	for _, path := range attachedPaths(binary) {
		if slices.Contains(available, path) && self.enabled(binary, version, path) {
			return path
		}
	}
	return ""
}
