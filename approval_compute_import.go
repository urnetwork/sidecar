//go:build !ios_extension

// Validation shared by an import reviewer and every approver, including devices without
// a local harness. The sealed fields never contribute text to a refusal or a support log.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"golang.org/x/net/publicsuffix"
)

// The immutable bounds of the first import format (§43.13).
type ProgramImportSettings struct {
	// Maximum commands in one private live card. Zero refuses any commands.
	CommandMaxCount int
	// Maximum displayed command name in bytes. Zero refuses any names.
	CommandNameMaxByteCount int
	// Maximum command description in bytes. Zero permits only empty descriptions.
	CommandDescriptionMaxByteCount int
	// Maximum import name length in bytes. Zero refuses all names.
	NameMaxByteCount int
	// Maximum number of host names per phase. Zero leaves no network.
	HostMaxCount int
	// Maximum hosts the setup's byte log names. Zero names only the approved ones.
	UsageMaxCount int
	// Maximum value in bytes of a non-secret environment variable. Zero permits only empty values.
	EnvMaxByteCount int
	// Minimum minutes before idle stop. Zero permits immediate stops.
	IdleMinMinutes uint32
	// Maximum minutes before idle stop. Zero refuses all positive waits.
	IdleMaxMinutes uint32
	// Minutes before idle stop when unspecified.
	IdleMinutes uint32
	// Default monthly budget for time and tokens. Zero refuses all spending.
	MonthNanoUsd uint64
	// Minimum minutes for a setup's four phases together (K-122). Zero permits any shorter time.
	SetupMinMinutes uint32
	// Maximum minutes for them. Zero refuses every time an import names.
	SetupMaxMinutes uint32
	// Minutes for them when unspecified, and of an import signed before its values had them. Zero leaves setup no time.
	SetupMinutes uint32
	// Time to undo what a Get left that was not signed. Zero undoes nothing.
	RollbackTimeout time.Duration
	// The commits of one branch a pull request is proposed for (§43.12): at most 250, the most a git host lists of one,
	// a reading. A longer branch stays in the person's store. Zero proposes none.
	BranchCommitMaxCount int
	// The title a pull request takes from its branch's first commit: at most 256 characters, what a git host takes, a
	// reading. Zero proposes none.
	PullTitleMaxCharCount int
}

// The formats an import may hold, in the order that decides its default harness (§43.6). A device names what it found
// from this list, and an approver refuses a name or an order it doesn't know.
const (
	importFormatAgentPlugins      = "Agent Plugins 1.0.0"
	importFormatClaudeMarketplace = "Claude Code marketplace"
	importFormatClaudePlugin      = "Claude Code plugin"
	importFormatCodex             = "Codex plugin or marketplace"
	importFormatGemini            = "Gemini CLI extension"
	importFormatSetup             = "A pack with its own setup"
	importFormatSkills            = "Agent Skills"
	importFormatServers           = "MCP servers"
	importFormatContext           = "Context files alone"
)

// Every format's name, in that order.
func importFormats() []string {
	return []string{
		importFormatAgentPlugins, importFormatClaudeMarketplace, importFormatClaudePlugin, importFormatCodex, importFormatGemini,
		importFormatSetup, importFormatSkills, importFormatServers, importFormatContext,
	}
}

// A fresh copy for every device or approver.
func DefaultProgramImportSettings() *ProgramImportSettings {
	return &ProgramImportSettings{
		BranchCommitMaxCount: 250, PullTitleMaxCharCount: 256,
		CommandMaxCount: 256, CommandNameMaxByteCount: 128, CommandDescriptionMaxByteCount: 1024,
		NameMaxByteCount: 32, HostMaxCount: 20, UsageMaxCount: 256, EnvMaxByteCount: 256, IdleMinMinutes: 5, IdleMaxMinutes: 240, IdleMinutes: 30, MonthNanoUsd: 20_000_000_000,
		SetupMinMinutes: 20, SetupMaxMinutes: 60, SetupMinutes: 20, RollbackTimeout: 20 * time.Minute}
}

// The protocol requires full commits and exact digests. A path through a branch is never a pin.
func importCommit(commit string) bool {
	if len(commit) != hex.EncodedLen(sha256.Size) && len(commit) != 40 {
		return false
	}
	decoded, err := hex.DecodeString(commit)
	return err == nil && hex.EncodeToString(decoded) == commit
}

// A single ordinary public hostname, or an explicit wildcard below a registrable domain.
func importPublicHost(name string, wildcards bool) bool {
	host, wildcard := strings.CutPrefix(name, "*.")
	if wildcard && !wildcards || !canonicalActionDomainForm(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home.arpa", ".onion", ".invalid"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.IndexFunc(last, unicode.IsLetter) >= 0
}

// A pack source never carries a credential, custom port or a fragment.
func importSourceUrl(source string) (*url.URL, error) {
	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "https" || parsed.Host != parsed.Hostname() || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" || parsed.ForceQuery || !importPublicHost(parsed.Host, false) {
		return nil, ErrCanonicalActionDetailInvalid
	}
	if strings.IndexFunc(parsed.Path, unicode.IsControl) >= 0 || parsed.RawPath != "" || strings.Contains(parsed.Path, "\\") || parsed.Path != "" && parsed.Path != "/" && !fs.ValidPath(strings.TrimSuffix(strings.TrimPrefix(parsed.Path, "/"), "/")) {
		return nil, ErrCanonicalActionDetailInvalid
	}
	return parsed, nil
}

// Keeps launchers, credentials, provider overrides and dynamic loader state under the image's control.
func (self *ProgramImportSettings) validEnv(name, value string) bool {
	if name == "" || name[0] >= '0' && name[0] <= '9' || len(value) > self.EnvMaxByteCount || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_') {
			return false
		}
	}
	for _, prefix := range []string{"UR_", "SIDECAR_", "LD_", "DYLD_", "BASH_", "PYTHON", "NODE_", "GIT_", "CLAUDE_", "ANTHROPIC_", "OPENAI_", "CODEX_", "COPILOT_", "XDG_", "GROK_", "GEMINI_", "NPM_CONFIG_", "RUBY", "PERL", "JAVA_", "JDK_", "GODEBUG", "GOFLAGS"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, suffix := range []string{"BASE_URL", "KEY", "TOKEN", "SECRET", "PROXY", "PASSWORD", "CREDENTIALS"} {
		if name == suffix || strings.HasSuffix(name, "_"+suffix) {
			return false
		}
	}
	if slices.Contains([]string{"PATH", "HOME", "SHELL", "IFS", "ENV", "USER", "LOGNAME", "TMPDIR", "CDPATH", "ZDOTDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "DISABLE_AUTOUPDATER", "DISABLE_ERROR_REPORTING", "BUN_OPTIONS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "BASH_ENV", "SHELLOPTS", "PROMPT_COMMAND"}, name) {
		return false
	}
	if (name == "DO_NOT_TRACK" || name == "DISABLE_TELEMETRY") && value != "1" {
		return false
	}
	return true
}

// A single owner/name in the member's store.
func importRepository(name string) bool {
	owner, repo, found := strings.Cut(name, "/")
	return found && owner != "" && repo != "" && fs.ValidPath(name) && strings.IndexFunc(name, unicode.IsControl) < 0 && !strings.ContainsAny(name, "\\:@?# ") && !strings.Contains(repo, "/")
}

// Every approver must understand and render the entire sealed reference.
func (self *ProgramImportSettings) validImport(detail *protocol.CanonicalActionDetail5) bool {
	fields := detail.GetImport()
	if fields == nil || detail.GetRole() != approvalComputeDetailRoleAgents || detail.GetHarness() != fields.Harness ||
		!isDnsLowerLdhLabel(detail.GetName()) || len(detail.GetName()) > self.NameMaxByteCount || len(detail.GetGrantId()) != 0 {
		return false
	}
	if _, err := importSourceUrl(fields.Source); err != nil || fields.Ref != "" && !importRef(fields.Ref) {
		return false
	}
	if !importCommit(fields.Commit) || fields.UpdateOf != "" && !importCommit(fields.UpdateOf) || len(fields.TreeSha256) != sha256.Size ||
		len(fields.Formats) == 0 || !slices.Contains([]string{"claude", "codex"}, fields.Harness) || fields.Model == "" || strings.IndexFunc(fields.Model, unicode.IsControl) >= 0 || !slices.Contains([]string{"cpu-2", "cpu-4", "cpu-8"}, fields.Size) ||
		fields.IdleStop < self.IdleMinMinutes || fields.IdleStop > self.IdleMaxMinutes || fields.BudgetMonth == 0 ||
		fields.SetupMinutes != 0 && (fields.SetupMinutes < self.SetupMinMinutes || fields.SetupMinutes > self.SetupMaxMinutes) ||
		!slices.Contains([]string{"default", "none", "hosts"}, fields.Egress) || (fields.Egress == "hosts") != (len(fields.RuntimeHosts) > 0) ||
		fields.Repo != "ask" && fields.Repo != "none" && !importRepository(fields.Repo) || len(fields.Licences) == 0 {
		return false
	}
	// A new or reordered format needs a reader that understands its default harness.
	formats := importFormats()
	previous := -1
	for _, name := range fields.Formats {
		current := slices.Index(formats, name)
		if current <= previous {
			return false
		}
		previous = current
	}
	for _, hosts := range [][]string{fields.SetupHosts, fields.RuntimeHosts} {
		if len(hosts) > self.HostMaxCount {
			return false
		}
		for _, host := range hosts {
			if !importPublicHost(host, true) {
				return false
			}
		}
	}
	for _, values := range [][]string{fields.SetupHosts, fields.RuntimeHosts, fields.On, fields.Off} {
		if !programActionSorted(values) {
			return false
		}
		for _, value := range values {
			if value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
				return false
			}
		}
	}
	for _, item := range fields.On {
		if slices.Contains(fields.Off, item) {
			return false
		}
	}
	env := map[string]string{}
	for _, entry := range fields.Env {
		if entry == nil || !self.validEnv(entry.Name, entry.Value) {
			return false
		}
		if _, exists := env[entry.Name]; exists {
			return false
		}
		env[entry.Name] = entry.Value
	}
	if env["DO_NOT_TRACK"] != "1" || env["DISABLE_TELEMETRY"] != "1" {
		return false
	}
	seen := map[string]bool{}
	for _, licence := range fields.Licences {
		if licence == nil || licence.Spdx == "" || strings.IndexFunc(licence.Spdx, unicode.IsControl) >= 0 || strings.Contains(licence.Path, "\\") || strings.IndexFunc(licence.Path, unicode.IsControl) >= 0 || !fs.ValidPath(licence.Path) || seen[licence.Path] {
			return false
		}
		seen[licence.Path] = true
	}
	if featured := fields.Featured; featured != nil && (featured.Name == "" || featured.Release == "" || len(featured.Sha256) != sha256.Size) {
		return false
	}
	return true
}

// A ref is a name to resolve once over HTTPS. It never becomes a command argument.
func importRef(ref string) bool {
	return fs.ValidPath(ref) && ref != "." && !strings.HasPrefix(ref, "-") && !strings.Contains(ref, "..") && !strings.ContainsAny(ref, "~^:?*[\\@ ") && strings.IndexFunc(ref, unicode.IsControl) < 0
}

// What removing an import deletes and keeps, as its page, the terminal and the approval card say it (§43.16).
const importRemovalLine = "This deletes the enclave and its snapshot. Your program history, branches and open pull requests stay."

// The approved runtime network determines whether the private-data crossing rule applies.
func importReach(egress string) string {
	return strings.Join(approvalNoteTexts(importReachNotes(egress)), " ")
}

// What importReach says, each sentence by its id: the import's network, and what it can read.
func importReachNotes(egress string) []*ApprovalNote {
	if egress == "none" {
		return []*ApprovalNote{
			approvalNoteSaying(ApprovalNoteImportOffline, "Runs in its own enclave, with no internet."),
			approvalNoteSaying(ApprovalNoteImportReadsAll, "In this version it can read your files, mail, calendar and history through sidecar, like your other enclaves, and asks before it writes or sends."),
		}
	}
	return []*ApprovalNote{
		approvalNoteSaying(ApprovalNoteImportOnline, "Runs in its own enclave, with your network's internet, like your other enclaves."),
		approvalNoteSaying(ApprovalNoteImportReadsRepos, "In this version it can read your repos and history through sidecar. It asks before it reads your mail, calendar, services or private files, and before it writes or sends."),
	}
}
