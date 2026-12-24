//go:build !js && !ios && !android && !sdk_mobile_bind

// `ur install <claude|codex|grok> [--agent <n>] [--instance <i>] [--project]` (§16.7, R-MCP-2, D-MCP-5,
// D-MCP-9, I-9; MCP-M3-16): ur's MCP entry, the ask rule naming each outward tool, and the hooks, in the harness's own
// files, with the release's plain skills beside them (DESIGN-COMPUTE §20.9; harness_install_skill.go), shown as a diff and then
// written, and a seal of what ur installed for the config check (harness_hash.go).
//
//	template   everything ur writes is one function of the harness, ur's absolute path (§4.10), the agent, the
//	           instance and the outward tools, so the seal names those inputs and re-running the install restores
//	           ur's entries: the sealed value comes from the template, never from a file as found (QD-103)
//	tools      the outward tools are §16.5's catalog's O tier (catalog.go), so a new O tool is asked about with no
//	           change here
//	edits      each file is brought to hold the template's entries by exact edits (harness_config.go): a missing
//	           entry inserted, a changed one replaced in place, a stale or second one of ur's removed, and nothing
//	           else touched, so a person's settings stay byte for byte; a file already holding them is left as it is
//	hooks      fail open by default (D-MCP-5): ur hook exits 0 whatever happens, and a lapse taints the run instead
//	           (hook_coverage.go). The fail-closed form, which a Team's record_required asks for (plan-MCP-record-
//	           required; MCP-M6-04; owner decision 305), puts Claude Code's onFailure block and Cursor's failClosed on
//	           every ur hook entry and --required on every hook command, so ur hook exits 2 when the daemon cannot
//	           take an event and the harness stops; Codex documents no fail-closed setting, so there --required's exit
//	           2 blocks a PreToolUse only while the hook runs. The form is a template input, so the seal holds it and a
//	           fail-open entry where the seal names the fail-closed one reads as a changed config, which taints. ur
//	           install writes it while a network its running daemon hosts sets ServiceSettings.record_required
//	           (config.proto field 9), read from that daemon's config head, or where its local flag asks, which a
//	           personal network keeps; and while a hosted network sets it, the daemon's config check reads a seal of
//	           the fail-open form as changed too (harness_hash.go), so an install made while no daemon answered taints
//	           until it runs again. Nothing here or in MCP sets record_required: an Owner or Admin does, with ur admin
//	           settings
//	write      each file by a temporary file in its own directory, synced, then renamed over it; a file the harness
//	           rewrote between the plan and the write is planned again from its new bytes, up to
//	           Ingest.HarnessInstallRetryCount times, since only ur's entries change and the person saw those
//	--project  the files a cloud session loads, committed in the project, and §5.8's `.ur` where none is
//	cloud      with a key file named (HarnessInstallArgs.CloudKeyFile; --project alone), the cloud profile: the
//	           committed SessionStart step first takes the auth key a setup step left in that file, `ur connect
//	           --token-file <path> --ephemeral`, then runs ur hook, in one command, since a harness runs an event's
//	           hooks side by side and the enrollment comes before any other ur step (§16.9; QD-041). The file names a
//	           path, never a key, and the seal holds it with the template's other inputs
//	telemetry  with a telemetry pair named (HarnessInstallArgs.Telemetry; a user install alone, of a harness that
//	           exports), the exporter's settings: Claude Code's env block, naming the daemon's loopback listener and
//	           its bearer token (harness_telemetry.go; QD-822). The pair is written beside the seals before any
//	           harness file, so the daemon can take the token by the time a harness presents it, and the diff shown
//	           never prints the token, nor the bearer of the [otel] table an earlier install wrote into Codex's
//	           config, which Codex's install now removes (QD-835)
//
// The vault-synced global harness config is plan-MCP-harness-config-schema's: until a reader of the vault's
// harness/config.json lands, the install takes local defaults and reads no vault (QD-116's interim).
//
// Package-level functions are safe for concurrent use.

package mcp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The harnesses this release's ur install offers, as `ur install` and `ur hook` name them: the default
// Ingest.InstallHarnesses, each a registered install (harnesses.go). A registered install the list does not hold is
// refused as not in this release.
func HarnessNames() []string {
	return HarnessNamesReleased(sidecar.DefaultSidecarSettings().Ingest)
}

// A harness name ur does not install into.
var ErrHarnessUnknown = errors.New("no such harness")

// §16.5's outward tools, sorted: the catalog's O tier, which every ask rule names.
func McpOutwardToolNames() []string {
	names := []string{}
	for _, design := range mcpCatalogDesign {
		if design.tier == McpTierOutward {
			names = append(names, design.name)
		}
	}
	slices.Sort(names)
	return names
}

// Whether a shared write or delete needs approval (§16.5). The server requires settings at startup.
// If they are missing, no shared write can take the ordinary path.
func McpAgentConfigPath(ingest *sidecar.SidecarIngestSettings, path string) bool {
	return ingest == nil || sidecar.SidecarAgentConfigPath(ingest, path)
}

// What one install is: the template's inputs and where its files go.
type HarnessInstallArgs struct {
	// Stage the private Claude preview on an explicit user request.
	Plugin bool
	// Only PlanHarnessRepair supplies the previous seal, so an ordinary install never adopts an unrelated inventory.
	repairSeal *HarnessSeal
	Locations  HarnessInstallLocations
	Harness    string
	// The agent label every MCP session of the entry acts as, "" for none (§5.8's --agent).
	Agent string
	// The daemon's instance; the default one is named nowhere.
	Instance string
	// A project install's directory, absolute; "" installs into the person's own files.
	ProjectDirectory string
	// The person's home, absolute: where a user install's files go.
	Home string
	// ur's absolute path, which every command names (§4.10).
	UrPath string
	// The instance's <state>, where the seal goes.
	StateDirectory string
	// The cloud profile's key file (§16.9; QD-041): the absolute path, in the session's VM, of the owner-only file a
	// setup step leaves the auth key in, which the committed SessionStart step takes with `ur connect --token-file`.
	// "" writes no connect step. A project install's alone, of a harness that reports a session's start.
	CloudKeyFile string
	// The fail-closed form (see the file header): a Team's ServiceSettings.record_required from M6, as ur
	// install reads it from a running daemon, or its local flag --record-required. False writes the fail-open
	// form, the default.
	RecordRequired bool
	// The instance's telemetry pair the exporter's settings name (harness_telemetry.go; QD-822): the one sealed under
	// StateDirectory, or one the caller drew where none is. Nil writes no exporter settings. A user install's alone,
	// of a harness HarnessExportsTelemetry names; any other is refused.
	Telemetry *HarnessTelemetry
	// The harness runs in an enclave, so its sidecar skill is the installed-enclave rendering, with the being-managed
	// lines (DESIGN-COMPUTE §20.9; harness_install_skill.go). False for every other install.
	Enclave bool
	// The release's ordered names from SetSkills, including an explicitly empty set. Nil retains the historical
	// rendering for callers that predate the release inventory.
	Skills         []string
	selectedSkills []*sidecar.SidecarSkill
	// Only the historical Core and Support rendering uses this switch.
	SupportSkill bool
	// The gateway's settings beside ur's entries (DESIGN-COMPUTE §8.8; harness_install_gateway.go): nil writes none. A
	// user install's alone, of a harness HarnessGatewayRefusal does not refuse.
	Gateway *HarnessGateway
	Ingest  *sidecar.SidecarIngestSettings
}

// `ur hook`'s flag on the fail-closed form's commands: exit 2 when the daemon cannot take the event.
const HarnessHookRequiredFlag = "--required"

// Claude Code's onFailure value that stops the harness when its hook fails (§16.7's table, v2.1.295 on).
const claudeHookOnFailureBlock = "block"

// The template's inputs: what ur writes into a harness's files is a function of these alone.
type harnessTemplate struct {
	plugin    bool
	locations HarnessInstallLocations
	harness   string
	urPath    string
	agent     string
	instance  string
	// sorted
	outwardTools []string
	// in whole seconds
	permissionTimeoutSeconds int
	// The cloud profile's key file, "" for none: the session-start step takes it before ur hook runs.
	cloudKeyFile string
	// The fail-closed form (HarnessInstallArgs.RecordRequired).
	recordRequired bool
	// The telemetry pair the exporter's settings name, nil for none (HarnessInstallArgs.Telemetry).
	telemetry *HarnessTelemetry
	// The sidecar skill's installed-enclave rendering (HarnessInstallArgs.Enclave), and support's skill beside it
	// (HarnessInstallArgs.SupportSkill).
	skillEnclave bool
	supportSkill bool
	skills       []*sidecar.SidecarSkill
	// The gateway's settings, nil for none (HarnessInstallArgs.Gateway).
	gateway *HarnessGateway
}

// The template of args, its outward tools the catalog's.
func newHarnessTemplate(harness string, urPath string, agent string, instance string, outwardTools []string, ingest *sidecar.SidecarIngestSettings) *harnessTemplate {
	if instance == sidecar.DefaultSidecarSettings().Instance {
		instance = ""
	}
	tools := slices.Clone(outwardTools)
	slices.Sort(tools)
	return &harnessTemplate{
		harness:                  harness,
		urPath:                   urPath,
		agent:                    agent,
		instance:                 instance,
		outwardTools:             tools,
		permissionTimeoutSeconds: int(ingest.PermissionHookTimeout / time.Second),
	}
}

// The sealed MCP entry names its binary, initial card label and instance (§7.12).
func (self *harnessTemplate) mcpArgs() []string {
	agent := self.agent
	if agent == "" {
		agent = self.harness
	}
	args := []string{"mcp", "--harness", self.harness, "--agent", agent}
	if self.instance != "" {
		args = append(args, "--instance", self.instance)
	}
	return args
}

// The hook command: ur hook <harness>, by ur's absolute path, quoted for the shell a harness runs it in.
func (self *harnessTemplate) hookCommand() string {
	command := harnessShellQuote(self.urPath) + " hook " + self.harness
	if self.instance != "" {
		command += " --instance " + harnessShellQuote(self.instance)
	}
	if self.recordRequired {
		command += " " + HarnessHookRequiredFlag
	}
	return command
}

// The session-start step: ur hook, and under the cloud profile the key file's connect step before it in the same
// command (HarnessCloudStartCommand).
func (self *harnessTemplate) startCommand() string {
	if self.cloudKeyFile == "" {
		return self.hookCommand()
	}
	return HarnessCloudStartCommand(self.urPath, self.cloudKeyFile, self.instance, self.hookCommand())
}

// text as one shell word: bare where it holds only safe bytes, else in single quotes.
func harnessShellQuote(text string) string {
	safe := text != ""
	for _, r := range text {
		if !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') || strings.ContainsRune("/._-+:@%=,", r)) {
			safe = false
			break
		}
	}
	if safe {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// A shell command's words, by POSIX quoting: single quotes literal, double quotes with \ escaping $ ` " \ and a
// newline, a bare \ escaping the next byte. Enough to read ur's own commands and the first word of anyone's.
func harnessShellWords(command string) []string {
	words := []string{}
	word := strings.Builder{}
	inWord := false
	for i := 0; i < len(command); i += 1 {
		c := command[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		case c == '\'':
			inWord = true
			end := strings.IndexByte(command[i+1:], '\'')
			if end < 0 {
				word.WriteString(command[i+1:])
				i = len(command)
				continue
			}
			word.WriteString(command[i+1 : i+1+end])
			i += end + 1
		case c == '"':
			inWord = true
			i += 1
			for ; i < len(command) && command[i] != '"'; i += 1 {
				if command[i] == '\\' && i+1 < len(command) && strings.ContainsRune("$`\"\\\n", rune(command[i+1])) {
					i += 1
				}
				word.WriteByte(command[i])
			}
		case c == '\\' && i+1 < len(command):
			inWord = true
			i += 1
			word.WriteByte(command[i])
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

// Whether words, a command's, are a step ur installs: ur hook, or the cloud profile's session-start step, which begins
// ur connect --token-file.
func harnessUrStepWords(words []string) bool {
	if len(words) < 2 {
		return false
	}
	return words[1] == "hook" || (words[1] == "connect" && 3 <= len(words) && words[2] == HarnessCloudKeyFileFlag)
}

// Whether a hook command is any ur's step: its first word's base name ur, then hook, or the cloud profile's connect.
// The install replaces every one of these, an older ur's included.
func harnessUrishCommand(command string) bool {
	words := harnessShellWords(command)
	if !harnessUrStepWords(words) {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(words[0], `\`, "/")))
	return strings.TrimSuffix(base, ".exe") == urBinaryName
}

// Whether a hook command is this ur's: its first word ur's absolute path exactly, then one of ur's steps.
func (self *harnessTemplate) ownsCommand(command string) bool {
	words := harnessShellWords(command)
	return harnessUrStepWords(words) && words[0] == self.urPath
}

// One kind of file ur writes entries into.
type harnessFileKind interface {
	// ur's entries the template puts in the file, as JSON's values once normalized: what the seal hashes.
	template(template *harnessTemplate) (any, error)
	// The next exact edit that brings content toward holding the template's entries, nil once it does.
	nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error)
	// The entries of this ur's that content holds, as JSON's values; the same shape as template's.
	extract(content []byte, template *harnessTemplate, maxDepth int) (any, error)
	// How many entries content holds that are not this ur's and can answer for one of its tools: a hook on a
	// permission or pre-tool event whose matcher covers ur's server, or an allow rule naming it (QD-103).
	competing(content []byte, template *harnessTemplate, maxDepth int) (int, error)
}

// One file of a harness's install.
type harnessFile struct {
	// absolute
	path string
	// a new file's
	mode os.FileMode
	kind harnessFileKind
}

// A harness's install: its files for a scope, and the settings files of a session's working directory.
type harnessInstallAdapter interface {
	// The files a user install writes under home, or a project install under directory, but the skills
	// (harnessInstallFiles).
	files(home string, projectDirectory string) []*harnessFile
	// The directory whose skills/ holds a user install's skills under home, or a project install's under directory
	// (harness_install_skill.go).
	skillDirectory(home string, projectDirectory string) string
	// The settings files of a session's working directory, whose competing entries the check counts at
	// SessionStart (QD-103).
	projectSettingsFiles(cwd string) []*harnessFile
	// DESIGN-COMPUTE §2.8's <harness>, <vendor> and <readers> for its binary, which the install's who-reads line names
	// (§47.7, D-FL-4; harness_install_words.go).
	words() harnessWords
}

// The installs, by harness, each registered from its harness's own file (registerMcpHarness).
var harnessInstallAdapters = map[string]harnessInstallAdapter{}

// An install whose harness's project files §16.7 does not name refuses --project (QD-1594).
type harnessProjectRefuser interface {
	// Why a project install is refused, naming the user form.
	projectRefusal() error
}

// A project install of a harness whose project files the design does not name.
var ErrHarnessProjectUnsupported = errors.New("no project install")

// The adapter's files and then the gateway's own. An install preview includes the plain skill files between them.
func harnessInstallFiles(adapter harnessInstallAdapter, home string, projectDirectory string, template *harnessTemplate, skills ...*harnessFile) []*harnessFile {
	files := template.locations.files(adapter, home, projectDirectory)
	if template.plugin {
		files = append(files, claudePluginFiles(home)...)
	}
	files = append(files, skills...)
	return append(files, harnessGatewayFiles(adapter, home, template)...)
}

// The mode a new file of a scope gets: the person's own files 0600, a project's committed ones 0644.
func harnessFileMode(projectDirectory string) os.FileMode {
	if projectDirectory != "" {
		return 0o644
	}
	return 0o600
}

// SHA-256 of ur's entries, value as JSON's, in RFC 8785's form (QD-103).
func harnessEntriesSha256(value any) ([sha256.Size]byte, error) {
	encoded, err := harnessJsonEncode(value, "", "")
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	canonical, err := sidecar.CanonicalJson([]byte(encoded))
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// The template's entries for file, normalized as a read-back is.
func harnessTemplateEntries(file *harnessFile, template *harnessTemplate) (any, error) {
	value, err := file.kind.template(template)
	if err != nil {
		return nil, err
	}
	return harnessJsonNormal(value)
}

// content brought to hold the template's entries by exact edits, nil edits for one that holds them already; refused
// past a bound on edits, which no real file reaches.
func harnessApplyTemplateEdits(file *harnessFile, content []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings, observe func([]byte, *harnessEdit)) ([]byte, error) {
	for range ingest.HarnessConfigEditCount {
		edit, err := file.kind.nextEdit(content, template, ingest.HarnessConfigDepthCount)
		if err != nil {
			return nil, err
		}
		if edit == nil {
			return content, nil
		}
		if observe != nil {
			observe(content, edit)
		}
		content = harnessApplyEdit(content, edit)
		if int64(len(content)) > ingest.HarnessConfigByteCount {
			return nil, harnessConfigError("past %d bytes", ingest.HarnessConfigByteCount)
		}
	}
	return nil, harnessConfigError("more edits than ur's entries need")
}

func harnessApplyTemplate(file *harnessFile, content []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) ([]byte, error) {
	return harnessApplyTemplateEdits(file, content, template, ingest, nil)
}

// A file's bytes, nil and false for none, refused past HarnessConfigByteCount.
func harnessReadFile(path string, ingest *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error) {
	return harnessReadFileWithOpen(path, ingest, os.Open)
}

// Reads the bounded bytes and mode of a regular file, using the caller's filesystem scope.
func harnessReadFileWithOpen(path string, ingest *sidecar.SidecarIngestSettings, open func(string) (*os.File, error)) ([]byte, os.FileMode, bool, error) {
	file, err := open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, false, harnessConfigError("not a regular file")
	}
	content, err := io.ReadAll(io.LimitReader(file, ingest.HarnessConfigByteCount+1))
	if err != nil {
		return nil, 0, false, err
	}
	if int64(len(content)) > ingest.HarnessConfigByteCount {
		return nil, 0, false, harnessConfigError("past %d bytes", ingest.HarnessConfigByteCount)
	}
	return content, info.Mode().Perm(), true, nil
}

// One file of a plan: its bytes before and after.
type HarnessFilePlan struct {
	target  string
	Path    string
	Existed bool
	Before  []byte
	After   []byte
	// A previously written plain skill leaving the release.
	Remove bool
	// The file's mode after: an existing file's kept.
	Mode os.FileMode
	// Whether the seal covers it. The installed skills and `.ur` are plain files.
	sealed bool
	file   *harnessFile
}

// Whether the plan changes the file.
func (self *HarnessFilePlan) Changed() bool {
	return self.Remove || !self.Existed || !bytes.Equal(self.Before, self.After)
}

// An install planned: each file's edit and the seal it writes.
type HarnessInstallPlan struct {
	scope        *harnessInstallScope
	scopedSeal   [sha256.Size]byte
	scopedFiles  []*harnessFile
	proofPreview *harnessProofPreview
	// One shared file changed after preview. Capture the insertion the writer actually applied.
	replanned bool
	args      *HarnessInstallArgs
	template  *harnessTemplate
	project   *harnessInstallProject
	// Claude's separate gateway settings, written and removed as one sealed whole (harness_install_gateway_claude.go).
	overlay *claudeOverlayPlan
	Files   []*HarnessFilePlan
	Seal    *HarnessSeal
	// Stale skills kept because a person edited them or another install needs them.
	KeptSkills []string
	// The line `ur install <binary>` prints after the diff and above its question: who reads what the harness reads
	// through ur's tools (DESIGN-COMPUTE §47.7, D-FL-4, D-FL-7), without a line ending.
	WhoReads    string
	skillRecord *harnessSkillRecordPlan
	// What a first --default replaces, written before any file; nil where none is new (harness_install_gateway.go).
	replaced *harnessGatewayReplaced
	// While Write writes: what puts it back if it stops (harness_install_record.go).
	record *harnessInstallRecord
}

// The gateway's settings the plan writes, nil for none: the ones asked, or those an earlier install sealed, carried.
func (self *HarnessInstallPlan) Gateway() *HarnessGateway {
	return self.template.gateway.clone()
}

// Plans an install by reading each file and making exact edits and a seal of the template. Writes nothing.
// Call Close on an abandoned project plan. Write closes the project scope once it returns.
func PlanHarnessInstall(args *HarnessInstallArgs) (*HarnessInstallPlan, error) {
	adapter, ok := harnessInstallAdapters[args.Harness]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
	}
	// dark until its conformance passes: refused before anything is read (QD-1589)
	if err := HarnessReleased(args.Harness, args.Ingest); err != nil {
		return nil, err
	}
	scope := harnessScopeFor(args.Harness)
	if err := args.Locations.check(args.Harness, args.ProjectDirectory, scope); err != nil {
		return nil, err
	}
	if !scope.matches(args.Home, args.StateDirectory) {
		return nil, harnessConfigError("install ownership is unavailable for this scope")
	}
	if !filepath.IsAbs(args.UrPath) {
		return nil, errors.New("ur's path is not absolute: every command names it whole (§4.10)")
	}
	if args.Agent != "" {
		if _, err := sidecar.ParseSidecarAgent(args.Agent); err != nil {
			return nil, err
		}
	}
	if refuser, ok := adapter.(harnessProjectRefuser); ok && args.ProjectDirectory != "" {
		return nil, refuser.projectRefusal()
	}
	if args.ProjectDirectory != "" && !filepath.IsAbs(args.ProjectDirectory) {
		return nil, errors.New("the project's directory is not absolute")
	}
	// no install goes ahead without naming who reads what the harness reads through ur (D-FL-4)
	words := adapter.words()
	if !words.complete() {
		return nil, fmt.Errorf("the install of %s names no company that reads what it reads through ur", args.Harness)
	}
	// A caller may reuse its argument object after preview. Never let a
	// later change retarget Changed or Write.
	snapshot := *args
	args = &snapshot
	plan := &HarnessInstallPlan{args: args, scope: scope, WhoReads: words.whoReadsLine()}
	readFile := harnessReadFile
	if scope != nil {
		if args.ProjectDirectory != "" || args.Gateway != nil || args.Telemetry != nil || args.selectedSkills != nil || args.Skills != nil {
			return nil, harnessConfigError("this scope supports ordinary user installs only")
		}
		ingest := *args.Ingest
		args.Ingest = &ingest
		home, err := scope.open(args.Home)
		if err != nil {
			return nil, err
		}
		defer home.Close()
		readFile = func(path string, ingest *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error) {
			relative, err := harnessRelativePath(args.Home, path)
			if err != nil {
				return nil, 0, false, err
			}
			current, err := ownedSnapshot(home, relative, ingest)
			if err != nil || !current.state.Present {
				return nil, 0, false, err
			}
			return current.content, current.info.Mode().Perm(), true, nil
		}
	}
	planned := false
	if args.ProjectDirectory != "" {
		project, err := openHarnessInstallProject(args.ProjectDirectory)
		if err != nil {
			return nil, err
		}
		plan.project = project
		readFile = project.readFile
		defer func() {
			if !planned {
				plan.Close()
			}
		}()
	}
	template := newHarnessTemplate(args.Harness, args.UrPath, args.Agent, args.Instance, McpOutwardToolNames(), args.Ingest)
	template.locations = args.Locations
	template.recordRequired = args.RecordRequired
	if args.CloudKeyFile != "" {
		if err := checkHarnessCloudKeyFile(args, adapter); err != nil {
			return nil, err
		}
		template.cloudKeyFile = args.CloudKeyFile
	}
	telemetry, err := checkHarnessTelemetry(args)
	if err != nil {
		return nil, err
	}
	template.telemetry = telemetry
	template.skillEnclave = args.Enclave
	template.supportSkill = args.SupportSkill
	if err := args.installSkills(template); err != nil {
		return nil, err
	}
	if scope != nil {
		// The generic gateway lookup uses an absolute seal path. This
		// fixture never carries a gateway, even from an earlier install.
		state, err := scope.open(args.StateDirectory)
		if err != nil {
			return nil, err
		}
		defer state.Close()
		seal, err := readOwnedInstallSeal(state, args.Harness, args.Ingest)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if seal != nil && seal.Gateway != nil {
			return nil, harnessConfigError("this scope cannot carry an earlier gateway")
		}
	} else {
		gateway, replaced, err := checkHarnessInstallGateway(args, adapter, template)
		if err != nil {
			return nil, err
		}
		template.gateway = gateway
		plan.replaced = replaced
	}
	if err := checkClaudePlugin(args, template); err != nil {
		return nil, err
	}
	plan.template = template
	if template.gateway != nil && args.Harness == claudeHookHarness {
		plan.overlay, err = previewClaudeOverlay(args.Home, args.Ingest)
		if err != nil {
			return nil, err
		}
		if err := checkClaudeGatewayDestination(args, template.gateway); err != nil {
			return nil, err
		}
		if err := plan.overlay.check(); err != nil {
			return nil, err
		}
		readFile = plan.overlay.read
	}
	skills := harnessInstallSkillFiles(adapter, args.Home, args.ProjectDirectory, template)
	for _, file := range harnessInstallFiles(adapter, args.Home, args.ProjectDirectory, template, skills...) {
		if _, skill := file.kind.(*harnessSkillFile); skill && scope == nil {
			if err := plan.checkSkillPath(file.path); err != nil {
				return nil, err
			}
		}
		filePlan, err := planHarnessFileWithRead(file, template, args.Ingest, readFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		_, skill := file.kind.(*harnessSkillFile)
		if !skill && scope == nil && plan.project == nil {
			filePlan.target, err = harnessInstallTarget(file.path)
			if err != nil {
				return nil, err
			}
		}
		filePlan.sealed = !skill
		plan.Files = append(plan.Files, filePlan)
	}
	if args.ProjectDirectory != "" {
		projectFile, err := planHarnessProjectFile(args, readFile)
		if err != nil {
			return nil, err
		}
		if projectFile != nil {
			plan.Files = append(plan.Files, projectFile)
		}
	}
	seal, err := newHarnessSeal(args, template, adapter)
	if err != nil {
		return nil, err
	}
	plan.Seal = seal
	if scope != nil {
		plan.scopedSeal, err = harnessInstallSealDigest(seal)
		if err != nil {
			return nil, err
		}
		for _, planned := range plan.Files {
			plan.scopedFiles = append(plan.scopedFiles, planned.file)
		}
	}
	if template.skills != nil {
		if err := plan.planSkillRecord(adapter); err != nil {
			return nil, err
		}
	}
	if plan.project != nil {
		if err := plan.project.check(); err != nil {
			return nil, err
		}
	}
	planned = true
	return plan, nil
}

// Closes the project's filesystem scope when the install will proceed no further.
func (self *HarnessInstallPlan) Close() {
	if self.project != nil {
		self.project.close()
	}
}

// One harness file's plan from its bytes now.
func planHarnessFile(file *harnessFile, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) (*HarnessFilePlan, error) {
	return planHarnessFileWithRead(file, template, ingest, harnessReadFile)
}

// Plans a file using the install's chosen reader, including a rooted project reader.
func planHarnessFileWithRead(file *harnessFile, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings, read func(string, *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error)) (*HarnessFilePlan, error) {
	before, mode, existed, err := read(file.path, ingest)
	if err != nil {
		return nil, err
	}
	after, err := harnessApplyTemplate(file, before, template, ingest)
	if err != nil {
		return nil, err
	}
	if !existed {
		mode = file.mode
	}
	return &HarnessFilePlan{Path: file.path, Existed: existed, Before: before, After: after, Mode: mode, file: file}, nil
}

// §5.8's `.ur` for a project install where none is: the agent, when one is named, so the project's sessions act as it.
// An existing `.ur` is the project's and stays as it is; nil then.
func planHarnessProjectFile(args *HarnessInstallArgs, read func(string, *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error)) (*HarnessFilePlan, error) {
	path := filepath.Join(args.ProjectDirectory, ".ur")
	_, _, existed, err := read(path, args.Ingest)
	if err != nil {
		return nil, err
	}
	if existed {
		return nil, nil
	}
	content := "# ur's project file (§5.8): the network and agent this project's sessions act as, safe to commit\n"
	if args.Agent != "" {
		content += "agent = " + harnessTomlString(args.Agent) + "\n"
	}
	if _, err := sidecar.ParseSidecarProject([]byte(content)); err != nil {
		return nil, err
	}
	return &HarnessFilePlan{Path: path, After: []byte(content), Mode: harnessFileMode(args.ProjectDirectory)}, nil
}

// Whether the plan changes anything: a file, the seal, or the telemetry pair it names. An install that stopped before its
// end always has something left to write.
func (self *HarnessInstallPlan) Changed() (bool, error) {
	if err := self.checkInstallScope(); err != nil {
		return false, err
	}
	if self.scope == nil {
		stopped, err := harnessInstallStopped(self.args.StateDirectory, self.args.Harness, self.args.ProjectDirectory, self.args.Ingest)
		if stopped || err != nil {
			return stopped, err
		}
	}
	if self.skillRecord != nil && !bytes.Equal(self.skillRecord.before, self.skillRecord.after) {
		return true, nil
	}
	for _, file := range self.Files {
		if file.Changed() {
			return true, nil
		}
	}
	if self.scope != nil {
		state, err := self.scope.open(self.args.StateDirectory)
		if err != nil {
			return false, err
		}
		defer state.Close()
		sealed, err := readOwnedInstallSeal(state, self.args.Harness, self.args.Ingest)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		record, err := harnessDomain(self.args.Harness).readOwnership(state, self.args.Ingest)
		if err != nil || record.Installing == nil && !record.matches(sealed) {
			return false, harnessConfigError("harness install has no matching first-write ownership")
		}
		if record.Installing != nil || record.Uninstalling != nil || !self.Seal.equal(sealed) {
			return true, nil
		}
		// An interrupted acknowledgement needs the ordinary metadata
		// confirmation even if the seal and all installed bytes match.
		return self.previewProof(state, record, sealed)
	}
	if telemetry := self.template.telemetry; telemetry != nil {
		sealed, err := ReadHarnessTelemetry(self.args.StateDirectory, self.args.Ingest.HarnessConfigByteCount)
		if err != nil || !telemetry.equal(sealed) {
			return true, nil
		}
	}
	sealed, err := readHarnessSeal(self.Seal.path(self.args.StateDirectory), self.args.Ingest.HarnessConfigByteCount)
	if err != nil {
		return true, nil
	}
	if self.usesOwnership() {
		pending, err := self.installPending(sealed)
		if pending || err != nil {
			return pending, err
		}
	}
	return !self.Seal.equal(sealed), nil
}

// The telemetry pair the plan writes, nil for none.
func (self *HarnessInstallPlan) Telemetry() *HarnessTelemetry {
	return self.template.telemetry
}

// What the diff shows in the token's place: the token is a credential, and a diff goes to a terminal an agent may
// read (I-7).
const harnessTelemetryTokenShown = "<telemetry token>"

// Every changed file's unified diff, with Ingest.HarnessDiffContextLineCount lines of context, its paths whole, no
// telemetry token printed (hiddenTokens).
func (self *HarnessInstallPlan) Diff() string {
	diff := strings.Builder{}
	for _, file := range self.Files {
		if !file.Changed() {
			continue
		}
		before := "a" + filepath.ToSlash(file.Path)
		if !file.Existed {
			before = "/dev/null"
		}
		after := "b" + filepath.ToSlash(file.Path)
		if file.Remove {
			after = "/dev/null"
		}
		diff.WriteString(harnessUnifiedDiff(before, after, file.Before, file.After, self.args.Ingest.HarnessDiffContextLineCount))
	}
	text := diff.String()
	for _, token := range self.hiddenTokens() {
		if token != "" {
			text = strings.ReplaceAll(text, token, harnessTelemetryTokenShown)
		}
	}
	return text
}

// Writes the telemetry pair where it is new, every changed file, each by a temporary file renamed over it, then the
// seal. What puts it all back is on disk before the first of them (harness_install_record.go). A stale Claude overlay always stops the write. A shared configuration the harness rewrote is replanned up to
// Ingest.HarnessInstallRetryCount times. A pair another install sealed since the plan stops the write before any file.
func (self *HarnessInstallPlan) Write() error {
	if self.template != nil && self.template.plugin {
		if err := checkClaudePluginDirectory(self.args.Home); err != nil {
			return err
		}
		for _, file := range self.Files {
			if file.file != nil {
				if _, ok := file.file.kind.(*claudePluginFile); ok {
					if err := self.checkPluginFile(file); err != nil {
						return err
					}
				}
			}
		}
	}
	owned := self.usesOwnership()
	if err := self.checkInstallScope(); err != nil {
		return err
	}
	if self.project != nil {
		defer self.Close()
		if err := self.project.check(); err != nil {
			return err
		}
	}
	if self.skillRecord != nil || self.scope == nil {
		lock, err := self.lockSkillInstall()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	if self.skillRecord != nil {
		if err := self.checkSkillPreview(); err != nil {
			return err
		}
	}
	if owned {
		harnessInstallWriteLock.Lock()
		defer harnessInstallWriteLock.Unlock()
		if self.proofPreview != nil {
			return self.acknowledgeProof()
		}
	}
	return self.recorded(func() error { return self.writeInstall(owned) })
}

// Write's writes, under its locks and its record.
func (self *HarnessInstallPlan) writeInstall(owned bool) error {
	if owned {
		handled, err := self.writeOwnedInstall()
		if handled || err != nil {
			return err
		}
		if self.scope != nil || self.args.Harness != codexHookHarness {
			return harnessConfigError("cannot establish first-write ownership for %s", self.args.Harness)
		}
	}
	edits, err := self.prepareInstallEdits()
	if err != nil {
		return err
	}
	if self.overlay != nil {
		if err := self.overlay.begin(); err != nil {
			return err
		}
	}
	if telemetry := self.template.telemetry; telemetry != nil {
		sealed, err := ReadHarnessTelemetry(self.args.StateDirectory, self.args.Ingest.HarnessConfigByteCount)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if err := writeHarnessTelemetry(self.args.StateDirectory, telemetry); err != nil {
				return fmt.Errorf("the telemetry pair: %w", err)
			}
		case err != nil:
			return fmt.Errorf("the telemetry pair: %w", err)
		case !telemetry.equal(sealed):
			return errors.New("another install sealed a telemetry pair since this one was planned: run ur install again")
		}
	}
	if self.replaced != nil {
		// what the gateway's default replaces is kept before anything is replaced
		if err := writeHarnessGatewayReplaced(self.args.StateDirectory, self.replaced); err != nil {
			return fmt.Errorf("the values the gateway's default replaces: %w", err)
		}
	}
	for _, file := range self.Files {
		if err := self.writeFile(file); err != nil {
			return fmt.Errorf("%s: %w", file.Path, err)
		}
	}
	if edits != nil && self.replanned {
		edits, err = self.prepareInstallEdits()
		if err != nil {
			return err
		}
	}
	if err := self.publishInstallEdits(edits); err != nil {
		return err
	}
	if err := self.publishSkillInventory(); err != nil {
		return err
	}
	if self.overlay != nil {
		expected, err := claudeGatewaySettings(self.template)
		if err != nil || !bytes.Equal(expected, self.overlay.before) {
			return claudeOverlayChanged()
		}
		return writeHarnessSealChecked(self.args.StateDirectory, self.Seal, self.overlay.check)
	}
	if self.project == nil {
		return writeHarnessSeal(self.args.StateDirectory, self.Seal)
	}
	if err := self.project.check(); err != nil {
		return err
	}
	return writeHarnessSealChecked(self.args.StateDirectory, self.Seal, self.project.check)
}

// Publish the ordinary plain inventory after all confirmed skill changes.
func (self *HarnessInstallPlan) publishSkillInventory() error {
	if record := self.skillRecord; record != nil && (record.staged || !bytes.Equal(record.before, record.after)) {
		var check func() error
		if self.project != nil {
			check = self.project.check
		}
		if err := harnessWriteFileIn(nil, record.path, record.after, 0o600, true, check); err != nil {
			return err
		}
	}
	return nil
}

// One file's write.
func (self *HarnessInstallPlan) writeFile(file *HarnessFilePlan) error {
	if self.overlay != nil {
		if file.Path == ClaudeGatewaySettingsPath(self.overlay.home) {
			return self.overlay.write(file, self.template)
		}
		if err := self.overlay.check(); err != nil {
			return err
		}
	}
	if !file.Changed() {
		return nil
	}
	if file.file != nil {
		if _, ok := file.file.kind.(*claudePluginFile); ok {
			check := func() error { return self.checkPluginFile(file) }
			if err := check(); err != nil {
				return err
			}
			return harnessWriteFileIn(nil, file.Path, file.After, file.Mode, true, check)
		}
	}
	if file.file != nil {
		if skill, ok := file.file.kind.(*harnessSkillFile); ok {
			if err := self.checkSkillFile(file); err != nil {
				return err
			}
			if file.Remove {
				return self.removeSkillFile(file.Path)
			}
			if self.skillRecord != nil && !skill.mirror {
				return self.writeSkill(file)
			}
			if self.project != nil {
				return self.project.writeFile(file.Path, file.After, file.Mode, false)
			}
			return harnessWriteFile(file.Path, file.After, file.Mode, true)
		}
	}
	ingest := self.args.Ingest
	readFile, writeFile := harnessReadFile, harnessWriteFile
	if self.project != nil {
		readFile, writeFile = self.project.readFile, self.project.writeFile
	}
	current := file
	for range max(1, ingest.HarnessInstallRetryCount) {
		now, mode, existed, err := readFile(current.Path, ingest)
		if err != nil {
			return err
		}
		if existed == current.Existed && bytes.Equal(now, current.Before) {
			if existed {
				current.Mode = mode
			}
			if self.project == nil {
				check := func() error {
					target, err := harnessInstallTarget(current.Path)
					if err != nil || target != file.target {
						return harnessConfigError("the link changed after the preview")
					}
					return nil
				}
				if err := check(); err != nil {
					return err
				}
				path := current.Path
				if file.target != "" {
					path = file.target
				}
				return harnessWriteFileIn(nil, path, current.After, current.Mode, true, check)
			}
			return writeFile(current.Path, current.After, current.Mode, false)
		}
		if current.file == nil {
			// a `.ur` that appeared since the plan is the project's: left as it is
			return nil
		}
		replanned, err := planHarnessFileWithRead(current.file, self.template, ingest, readFile)
		if err != nil {
			return err
		}
		replanned.sealed = current.sealed
		replanned.target = file.target
		*file = *replanned
		self.replanned = true
		current = file
		if err := self.recordReplanned(file); err != nil {
			return err
		}
	}
	return errors.New("the harness kept rewriting the file: run ur install again")
}

// Writes content to path by a temporary file in its directory, synced and renamed over it, the directory made where
// missing, private ones for a user install.
func harnessWriteFile(path string, content []byte, mode os.FileMode, private bool) error {
	return harnessWriteFileIn(nil, path, content, mode, private, nil)
}

// Writes as harnessWriteFileIn does, or with exclusive creates a missing entry by linking the synced temporary file
// under root, so a concurrent creator wins without having their file overwritten.
func harnessPublishFile(root *os.Root, path string, content []byte, mode os.FileMode, private bool, beforeRename func() error, exclusive bool) error {
	return harnessWriteStagedFile(root, path, content, mode, private, beforeRename, nil, exclusive)
}

// Writes by temporary rename under root when one is held, with a final scope check before publication.
func harnessWriteFileIn(root *os.Root, path string, content []byte, mode os.FileMode, private bool, beforeRename func() error) error {
	return harnessWriteStagedFileIn(root, path, content, mode, private, beforeRename, nil)
}

// Random bytes in the private staged file name format, also checked when reading an interrupted install.
const harnessInstallSuffixByteCount = 8

// For an owned plain skill the private record names the synced stage before rename, following restore_journal.go.
// The stage must survive a failed rename once published, so that a retry can tell it did not install the file.
func harnessWriteStagedFileIn(root *os.Root, path string, content []byte, mode os.FileMode, private bool, beforeRename func() error, publish func(string) (bool, error)) error {
	return harnessWriteStagedFile(root, path, content, mode, private, beforeRename, publish, false)
}

// The staged write both forms share: exclusive links the stage into a missing entry rather than renaming over one.
func harnessWriteStagedFile(root *os.Root, path string, content []byte, mode os.FileMode, private bool, beforeRename func() error, publish func(string) (bool, error), exclusive bool) error {
	mkdirAll, openFile, rename, remove, open := os.MkdirAll, os.OpenFile, os.Rename, os.Remove, os.Open
	if root != nil {
		mkdirAll, openFile, rename, remove, open = root.MkdirAll, root.OpenFile, root.Rename, root.Remove, root.Open
	}
	directory := filepath.Dir(path)
	directoryMode := os.FileMode(0o755)
	if private {
		directoryMode = 0o700
	}
	if err := mkdirAll(directory, directoryMode); err != nil {
		return err
	}
	harnessInstallStep(directory)
	suffix := make([]byte, harnessInstallSuffixByteCount)
	rand.Read(suffix)
	temporaryPath := filepath.Join(directory, "."+filepath.Base(path)+harnessInstallStageInfix+hex.EncodeToString(suffix))
	temporary, err := openFile(temporaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			temporary.Close()
			remove(temporaryPath)
		}
	}()
	if _, err := temporary.Write(content); err != nil {
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	harnessInstallStep(path)
	if publish != nil {
		// Retain the stage once the intent is durable, including if the last preimage check failed.
		committed, err = publish(filepath.Base(temporaryPath))
		if err != nil {
			return err
		}
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	if exclusive {
		if root == nil {
			return os.ErrInvalid
		}
		if err := root.Link(temporaryPath, path); err != nil {
			return err
		}
		harnessInstallStep(path)
		if err := remove(temporaryPath); err != nil {
			return err
		}
	} else if err := rename(temporaryPath, path); err != nil {
		return err
	}
	committed = true
	harnessInstallStep(path)
	// the rename's own durability, where the platform syncs a directory
	if handle, err := open(directory); err == nil {
		handle.Sync()
		handle.Close()
	}
	return nil
}

// Replace a file within an existing root without creating its parent directory.
func harnessReplaceFile(root *os.Root, path string, content []byte, mode os.FileMode) error {
	return harnessReplaceFileChecked(root, path, content, mode, nil)
}

// Recheck the project's directory just before publishing the completed replacement.
func harnessReplaceFileChecked(root *os.Root, path string, content []byte, mode os.FileMode, beforeRename func() error) error {
	directory := filepath.Dir(path)
	suffix := make([]byte, harnessInstallSuffixByteCount)
	rand.Read(suffix)
	temporaryPath := filepath.Join(directory, "."+filepath.Base(path)+harnessInstallStageInfix+hex.EncodeToString(suffix))
	temporary, err := root.OpenFile(temporaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			temporary.Close()
			root.Remove(temporaryPath)
		}
	}()
	if _, err := temporary.Write(content); err != nil {
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	harnessInstallStep(path)
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	if err := root.Rename(temporaryPath, path); err != nil {
		return err
	}
	committed = true
	harnessInstallStep(path)
	harnessSyncDirectory(root, directory)
	return nil
}

// The change's own durability, where the platform syncs a directory.
func harnessSyncDirectory(root *os.Root, directory string) {
	if handle, err := root.Open(directory); err == nil {
		handle.Sync()
		handle.Close()
	}
}

// A unified diff of before and after, context lines of context, or "" for none. The common head and tail are set
// aside first, so a large file's diff costs only its changed middle.
func harnessUnifiedDiff(beforeName string, afterName string, before []byte, after []byte, context int) string {
	if bytes.Equal(before, after) {
		return ""
	}
	beforeLines := harnessDiffLines(before)
	afterLines := harnessDiffLines(after)
	head := 0
	for head < len(beforeLines) && head < len(afterLines) && beforeLines[head] == afterLines[head] {
		head += 1
	}
	tail := 0
	for tail < len(beforeLines)-head && tail < len(afterLines)-head &&
		beforeLines[len(beforeLines)-1-tail] == afterLines[len(afterLines)-1-tail] {
		tail += 1
	}
	middleBefore := beforeLines[head : len(beforeLines)-tail]
	middleAfter := afterLines[head : len(afterLines)-tail]

	// the middle's longest common subsequence, by lengths from the end
	lengths := make([][]int, len(middleBefore)+1)
	for i := range lengths {
		lengths[i] = make([]int, len(middleAfter)+1)
	}
	for i := len(middleBefore) - 1; 0 <= i; i -= 1 {
		for j := len(middleAfter) - 1; 0 <= j; j -= 1 {
			if middleBefore[i] == middleAfter[j] {
				lengths[i][j] = lengths[i+1][j+1] + 1
			} else {
				lengths[i][j] = max(lengths[i+1][j], lengths[i][j+1])
			}
		}
	}
	type diffLine struct {
		op     byte
		text   string
		before int
		after  int
	}
	lines := []diffLine{}
	for i := range head {
		lines = append(lines, diffLine{op: ' ', text: beforeLines[i], before: i, after: i})
	}
	i, j := 0, 0
	for i < len(middleBefore) || j < len(middleAfter) {
		switch {
		case i < len(middleBefore) && j < len(middleAfter) && middleBefore[i] == middleAfter[j]:
			lines = append(lines, diffLine{op: ' ', text: middleBefore[i], before: head + i, after: head + j})
			i, j = i+1, j+1
		case i < len(middleBefore) && (j == len(middleAfter) || lengths[i+1][j] >= lengths[i][j+1]):
			// a removal before an addition, as diff shows them
			lines = append(lines, diffLine{op: '-', text: middleBefore[i], before: head + i, after: head + j})
			i += 1
		default:
			lines = append(lines, diffLine{op: '+', text: middleAfter[j], before: head + i, after: head + j})
			j += 1
		}
	}
	for k := range tail {
		lines = append(lines, diffLine{op: ' ', text: beforeLines[len(beforeLines)-tail+k],
			before: len(beforeLines) - tail + k, after: len(afterLines) - tail + k})
	}

	diff := strings.Builder{}
	fmt.Fprintf(&diff, "--- %s\n+++ %s\n", beforeName, afterName)
	for start := 0; start < len(lines); {
		if lines[start].op == ' ' {
			start += 1
			continue
		}
		// a hunk: from context lines before the first change to context lines past the last change within reach
		first := max(0, start-context)
		end := start
		for k := start; k < len(lines); k += 1 {
			if lines[k].op != ' ' {
				end = k
			} else if context*2 < k-end {
				break
			}
		}
		last := min(len(lines)-1, end+context)
		beforeCount, afterCount := 0, 0
		for _, line := range lines[first : last+1] {
			if line.op != '+' {
				beforeCount += 1
			}
			if line.op != '-' {
				afterCount += 1
			}
		}
		beforeStart := lines[first].before + 1
		afterStart := lines[first].after + 1
		if beforeCount == 0 {
			beforeStart -= 1
		}
		if afterCount == 0 {
			afterStart -= 1
		}
		fmt.Fprintf(&diff, "@@ -%d,%d +%d,%d @@\n", beforeStart, beforeCount, afterStart, afterCount)
		for _, line := range lines[first : last+1] {
			diff.WriteByte(line.op)
			diff.WriteString(line.text)
			diff.WriteByte('\n')
		}
		start = last + 1
	}
	return diff.String()
}

// content's lines, a final line without its newline marked as such.
func harnessDiffLines(content []byte) []string {
	if len(content) == 0 {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	if lines[len(lines)-1] == "" {
		return lines[:len(lines)-1]
	}
	lines[len(lines)-1] += "\n\\ No newline at end of file"
	return lines
}
