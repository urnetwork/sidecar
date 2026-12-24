//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Stock jj on an evs repo (DESIGN-THIRD-PASS.md 52.3; R-JJ-2, D-JJ-3). jj runs git for its transfers, so ur:// works
// through git-remote-ur as it does for git. What jj lacks there is what git takes from the clone's git config, which
// jj does not read: it keeps a repo's settings outside the repo, so only jj itself can write them.
//
//	identity   user.name, the agent's label, and user.email, <client_id>@ur.invalid (owner decision 81), as pre-receive
//	           asks of a new commit's committer. The author can still be another person
//	bookmarks  templates.git_push_bookmark, so `jj git push -c` makes a bookmark under ur/<sidecar_id>/, this sidecar's
//	           own refs (§11.8), which a non-admin may amend and push again
//	enclave    snapshot.auto-track none() in an agents' enclave alone, so an agent adds files by name (Q-JJ-5)
//	restated   a change made before the settings keeps its old committer, which pre-receive refuses: setup has jj
//	           rewrite those no remote bookmark holds, one operation `jj undo` takes back. Their authors stay
//	refused    a git under 2.42, which jj needs and is above the local tier's own floor; a repo whose tip requires
//	           ur/lfs objects, since jj checks git-lfs pointers out as text; a jj repo that keeps no git. All are
//	           checked before anything is written
//	tested     the current jj release and the two before it. Another runs, and the result says it is untested
//
// The person's own jj runs as them, in their environment. Nothing here points jj at the daemon's bare repository, whose
// refs would then move without evs.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The git jj needs for its transfers, and the jj releases the tests run: a change here goes with
// sidecartest's TestJj legs and the enclave image's pin.
var (
	evsJjMinGitVersion       = [3]int{2, 42, 0}
	evsJjOldestTestedVersion = [3]int{0, 46, 0}
	evsJjNewestTestedVersion = [3]int{0, 48, 0}
)

// The daemon's method that answers whom jj commits as (cli's cmd_jj.go): ids and a label, no secret.
const DaemonMethodJjIdentity = "evs.jj.identity"

// The all-zero id of jj's root commit, which no git object has.
const evsJjRootCommitText = "0000000000000000000000000000000000000000"

var (
	// No jj at the path given, or one that names no version.
	ErrEvsJjAbsent = errors.New("evs: no jj was found")
	// The directory is in no jj repository, or in one that keeps no git.
	ErrEvsJjNoRepository = errors.New("evs: no jj repository on git here")
	// The git jj would run is under 2.42, or absent.
	ErrEvsJjGitTooOld = errors.New("evs: jj needs a newer git")
	// The repo's tip requires git-lfs objects.
	ErrEvsJjLfs = errors.New("evs: jj does not check out this repo's git-lfs files")
	// A jj command failed: its own words follow, for the person who ran it.
	ErrEvsJjFailed = errors.New("evs: jj failed")
)

// Lets ur jj setup ask from an agents' container too, where the skill sends an agent.
func init() {
	registerEnclaveContainerSocketMethod(DaemonModeControl, DaemonMethodJjIdentity)
}

// One of a repo's jj settings, its value as TOML.
type EvsJjSetting struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// the value as text, before its TOML
	text string
}

// Who jj commits as, and where.
type EvsJjIdentity struct {
	ClientId  Id
	SidecarId Id
	// user.name. Empty is the sidecar's id, as a mount's label is.
	AgentLabel string
	// An agents' enclave, where jj must not snapshot a file nobody added (Q-JJ-5).
	Enclave bool
}

// What setup writes, in order: see the file header. The first two are what a push needs.
func EvsJjSettingsOf(identity *EvsJjIdentity) []*EvsJjSetting {
	label := identity.AgentLabel
	if label == "" {
		label = identity.SidecarId.String()
	}
	settings := []*EvsJjSetting{
		newEvsJjSetting("user.name", label),
		newEvsJjSetting("user.email", SidecarCommitterEmail(identity.ClientId)),
		newEvsJjSetting("templates.git_push_bookmark", strconv.Quote(string(EvsOwnedRefName(identity.SidecarId, "")))+" ++ change_id.short()"),
	}
	if identity.Enclave {
		settings = append(settings, newEvsJjSetting("snapshot.auto-track", "none()"))
	}
	return settings
}

// A setting of text.
func newEvsJjSetting(name string, text string) *EvsJjSetting {
	return &EvsJjSetting{Name: name, Value: evsJjToml(text), text: text}
}

// text as a TOML basic string.
func evsJjToml(text string) string {
	quoted := &strings.Builder{}
	quoted.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			quoted.WriteByte('\\')
			quoted.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(quoted, "\\u%04x", r)
		default:
			quoted.WriteRune(r)
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

// The command that writes the setting, for a person to run in a shell. jj reads a value as TOML first, so text that
// may be TOML (a number, a date, true) goes quoted; the rest goes bare.
func (self *EvsJjSetting) Command() string {
	return "jj config set --repo " + self.Name + " " + self.shellArgument()
}

// The value as one shell word.
func (self *EvsJjSetting) shellArgument() string {
	bare, spaced := self.text != "", false
	for i, r := range self.text {
		letter := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
		if !letter && (i == 0 || !strings.ContainsRune("0123456789 .-_@", r)) {
			bare = false
		}
		spaced = spaced || r == ' '
	}
	switch self.text {
	case "true", "false", "inf", "nan":
		bare = false
	}
	// an email holds an @, which no TOML value outside quotes does
	bare = bare || strings.HasSuffix(self.text, evsCommitterDomain)
	if !bare {
		return "'" + strings.ReplaceAll(self.Value, "'", `'\''`) + "'"
	}
	if spaced {
		return "'" + self.text + "'"
	}
	return self.text
}

// What a person's jj runs under.
type EvsJjSettings struct {
	// How long one jj command may take, a clone's apart: 2 minutes, since the first command in a large clone indexes
	// its history. 0: no bound but the caller's.
	CommandTimeout time.Duration
	// The most bytes kept of a command's output: 1 MiB, far past the lists read here. 0 keeps none.
	OutputMaxByteCount int64
}

// The defaults, a fresh value each call.
func DefaultEvsJjSettings() *EvsJjSettings {
	return &EvsJjSettings{CommandTimeout: 2 * time.Minute, OutputMaxByteCount: 1024 * 1024}
}

// What OpenEvsJj takes.
type EvsJjArgs struct {
	// The person's jj, absolute.
	Path string
	// The environment jj and its git run in, the person's own. Nil is this process's.
	Environment []string
	// Where a clone's progress goes. Nil drops it.
	Progress io.Writer
	// Nil is DefaultEvsJjSettings.
	Settings *EvsJjSettings
	// The local tier's, for the git-lfs check.
	Evs *EvsSettings
	// Nil is real time.
	Clock Clock
}

// The person's jj. Safe for concurrent use.
type EvsJj struct {
	path        string
	version     [3]int
	environment []string
	progress    io.Writer
	settings    *EvsJjSettings
	evs         *EvsSettings
	clock       Clock
}

// The jj at args.Path, its version read. ErrEvsJjAbsent when it does not run or names none.
func OpenEvsJj(ctx context.Context, args *EvsJjArgs) (*EvsJj, error) {
	if !filepath.IsAbs(args.Path) || args.Evs == nil {
		return nil, fmt.Errorf("%w: jj by an absolute path", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEvsJjSettings()
	}
	environment := args.Environment
	if environment == nil {
		environment = os.Environ()
	}
	self := &EvsJj{path: args.Path, environment: environment, progress: args.Progress, settings: settings, evs: args.Evs, clock: clockOrReal(args.Clock)}
	out, err := self.run(ctx, "", "--version")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsJjAbsent, err)
	}
	// "jj 0.48.0", or "jj 0.48.0-<commit>" for a build off a release
	name, rest, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	version, err := evsParseGitVersion("git version " + rest)
	if name != "jj" || err != nil {
		return nil, fmt.Errorf("%w: %s names no version", ErrEvsJjAbsent, filepath.Base(args.Path))
	}
	self.version = version
	return self, nil
}

// The version, "0.48.0".
func (self *EvsJj) Version() string {
	return evsVersionText(self.version)
}

// Why this release is not one the tests run, empty for one that is.
func (self *EvsJj) Untested() string {
	switch {
	case evsCompareGitVersion(self.version, evsJjOldestTestedVersion) < 0:
		return fmt.Sprintf("jj %s is older than the releases tested with ur://, %s and later", self.Version(), evsVersionText(evsJjOldestTestedVersion))
	case 0 < evsCompareGitVersion([3]int{self.version[0], self.version[1]}, [3]int{evsJjNewestTestedVersion[0], evsJjNewestTestedVersion[1]}):
		return fmt.Sprintf("jj %s is newer than the releases tested with ur://, through %s", self.Version(), evsVersionText(evsJjNewestTestedVersion))
	}
	return ""
}

// "2.42.0".
func evsVersionText(version [3]int) string {
	return fmt.Sprintf("%d.%d.%d", version[0], version[1], version[2])
}

// Runs one jj command in dir, empty for this process's directory, bounded by CommandTimeout, answering its output. A
// failure is ErrEvsJjFailed with jj's own words.
func (self *EvsJj) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if 0 < self.settings.CommandTimeout {
		stop := self.clock.AfterFunc(self.settings.CommandTimeout, cancel)
		defer stop()
	}
	stdout, stderr := &evsJjOutput{maxByteCount: self.settings.OutputMaxByteCount}, &evsJjOutput{maxByteCount: self.settings.OutputMaxByteCount}
	if err := self.command(runCtx, dir, stdout, stderr, args...).Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %s: %w: %s", ErrEvsJjFailed, evsJjCommandName(args), err, strings.TrimSpace(stderr.buffer.String()))
	}
	return stdout.buffer.Bytes(), nil
}

// One command, with no pager and no color, since a program reads it.
func (self *EvsJj) command(ctx context.Context, dir string, stdout io.Writer, stderr io.Writer, args ...string) *exec.Cmd {
	command := CommandWithoutWindow(exec.CommandContext(ctx, self.path, append([]string{"--no-pager", "--color=never"}, args...)...))
	command.Dir = dir
	command.Env = self.environment
	command.Stdout, command.Stderr = stdout, stderr
	return command
}

// The leading words of a command, its options and their values left out, for an error.
func evsJjCommandName(args []string) string {
	end := 0
	for end < len(args) && end < 3 && !strings.HasPrefix(args[end], "-") {
		end += 1
	}
	if end == 0 {
		return strings.Join(args, " ")
	}
	return strings.Join(args[:end], " ")
}

// A command's output, what passes the bound dropped.
type evsJjOutput struct {
	buffer       bytes.Buffer
	maxByteCount int64
}

// Keeps what fits.
func (self *evsJjOutput) Write(data []byte) (int, error) {
	if room := max(0, self.maxByteCount-int64(self.buffer.Len())); room < int64(len(data)) {
		self.buffer.Write(data[:room])
		return len(data), nil
	}
	return self.buffer.Write(data)
}

// A jj workspace.
type EvsJjWorkspace struct {
	// Its root, absolute.
	Dir string
	// Its git repository, beside it when colocated.
	GitDir string
	// Its remotes' URLs by name.
	Remotes map[string]string
}

// The workspace dir is in. ErrEvsJjNoRepository when there is none, or it keeps no git. The working copy is not
// snapshotted.
func (self *EvsJj) Workspace(ctx context.Context, dir string) (*EvsJjWorkspace, error) {
	root, err := self.run(ctx, dir, "root", "--ignore-working-copy")
	if err != nil {
		return nil, evsJjNoRepository(ctx, err)
	}
	gitDir, err := self.run(ctx, dir, "git", "root", "--ignore-working-copy")
	if err != nil {
		return nil, evsJjNoRepository(ctx, err)
	}
	listed, err := self.run(ctx, dir, "git", "remote", "list", "--ignore-working-copy")
	if err != nil {
		return nil, err
	}
	workspace := &EvsJjWorkspace{Dir: evsJjLine(root), GitDir: evsJjLine(gitDir), Remotes: map[string]string{}}
	for line := range strings.Lines(string(listed)) {
		if fields := strings.Fields(line); 2 <= len(fields) {
			workspace.Remotes[fields[0]] = fields[1]
		}
	}
	return workspace, nil
}

// err as ErrEvsJjNoRepository, the caller's own end kept as it is.
func evsJjNoRepository(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return err
	}
	return fmt.Errorf("%w: %w", ErrEvsJjNoRepository, err)
}

// A command's one line, its spaces kept.
func evsJjLine(out []byte) string {
	return strings.TrimRight(string(out), "\r\n")
}

// The git jj runs from dir, held to jj's floor. ErrEvsJjGitTooOld names the version found.
func (self *EvsJj) checkGit(ctx context.Context, dir string) (string, [3]int, error) {
	none := [3]int{}
	gitPath := "git"
	if out, err := self.run(ctx, dir, "config", "get", "git.executable-path", "--ignore-working-copy"); err == nil && evsJjLine(out) != "" {
		gitPath = evsJjLine(out)
	}
	resolved, err := self.lookPath(gitPath)
	if err != nil {
		return "", none, fmt.Errorf("%w: it takes %s or later, and there is none", ErrEvsJjGitTooOld, evsVersionText(evsJjMinGitVersion))
	}
	command := CommandWithoutWindow(exec.CommandContext(ctx, resolved, "--version"))
	command.Env, command.Dir = self.environment, dir
	out, err := command.Output()
	if err != nil {
		return "", none, fmt.Errorf("%w: %s does not run", ErrEvsJjGitTooOld, resolved)
	}
	version, err := evsParseGitVersion(string(out))
	if err != nil {
		return "", none, err
	}
	if evsCompareGitVersion(version, evsJjMinGitVersion) < 0 {
		return "", none, fmt.Errorf("%w: it takes %s or later, and %s is git %s", ErrEvsJjGitTooOld,
			evsVersionText(evsJjMinGitVersion), resolved, evsVersionText(version))
	}
	return resolved, version, nil
}

// name in the PATH jj sees, absolute.
func (self *EvsJj) lookPath(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	path := ""
	for _, entry := range self.environment {
		if value, found := strings.CutPrefix(entry, "PATH="); found {
			path = value
		}
	}
	if path == os.Getenv("PATH") {
		found, err := exec.LookPath(name)
		if err != nil {
			return "", err
		}
		return filepath.Abs(found)
	}
	for _, directory := range filepath.SplitList(path) {
		if found, err := exec.LookPath(filepath.Join(directory, name)); err == nil && filepath.IsAbs(found) {
			return found, nil
		}
	}
	return "", exec.ErrNotFound
}

// ErrEvsJjLfs with a path that needs its object, when a tip a checkout stands on requires one: the trunk's, and the
// working copy's parents'.
func (self *EvsJj) checkLfs(ctx context.Context, workspace *EvsJjWorkspace, gitPath string) error {
	tips, err := self.run(ctx, workspace.Dir, "log", "--ignore-working-copy", "--no-graph", "-r", "trunk() | @-", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return err
	}
	home, err := os.MkdirTemp("", "ur-jj-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	git, err := NewEvsGitRunner(ctx, gitPath, home, self.evs, self.clock)
	if err != nil {
		return err
	}
	repo := &EvsLfsGitRepo{Git: git, Dir: workspace.GitDir, Settings: self.evs}
	for _, text := range strings.Fields(string(tips)) {
		if text == evsJjRootCommitText {
			continue
		}
		tip, err := evsGitOidDecodeHex([]byte(text))
		if err != nil {
			return fmt.Errorf("%w: a commit id of another form", ErrEvsJjFailed)
		}
		if err := evsJjRefuseLfs(ctx, repo, tip); err != nil {
			return err
		}
	}
	return nil
}

// ErrEvsJjLfs when tip requires git-lfs objects, naming a path that does.
func evsJjRefuseLfs(ctx context.Context, repo *EvsLfsGitRepo, tip EvsGitOid) error {
	required, err := EvsLfsRequired(ctx, repo, tip)
	if err != nil {
		return err
	}
	switch len(required) {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w: %s would be a pointer. Use git in this repo", ErrEvsJjLfs, required[0].Path)
	}
	return fmt.Errorf("%w: %s and %d more would be pointers. Use git in this repo", ErrEvsJjLfs, required[0].Path, len(required)-1)
}

// Whether jj can check the mount's main out: ErrEvsJjLfs when it requires git-lfs objects, nil for a repo with no main
// yet. ur mount add --jj asks before it clones.
func (self *EvsLocalRepo) CheckJj(ctx context.Context) error {
	out, err := self.git.Run(ctx, self.BareDir, "rev-parse", "--verify", "--quiet", evsGitBranchPrefix+string(EvsMainRefName))
	if code, exited := EvsGitExitCode(err); exited && code == 1 {
		return nil
	}
	if err != nil {
		return err
	}
	tip, err := evsGitOidDecodeHex(bytes.TrimSpace(out))
	if err != nil {
		return err
	}
	return evsJjRefuseLfs(ctx, &EvsLfsGitRepo{Git: self.git, Dir: self.BareDir, Settings: self.git.settings}, tip)
}

// What Setup did.
type EvsJjSetupResult struct {
	Dir        string          `json:"dir"`
	JjVersion  string          `json:"jj_version"`
	GitVersion string          `json:"git_version"`
	Settings   []*EvsJjSetting `json:"settings"`
	// Changes made before the settings, given the new committer.
	RestatedCount int `json:"restated_count"`
	// Why this jj release is untested, empty for a tested one.
	Untested string `json:"untested,omitempty"`
}

// Writes identity's settings into workspace's repo: see the file header. Again is the same, with nothing to restate.
func (self *EvsJj) Setup(ctx context.Context, workspace *EvsJjWorkspace, identity *EvsJjIdentity) (*EvsJjSetupResult, error) {
	gitPath, gitVersion, err := self.checkGit(ctx, workspace.Dir)
	if err != nil {
		return nil, err
	}
	if err := self.checkLfs(ctx, workspace, gitPath); err != nil {
		return nil, err
	}
	result := &EvsJjSetupResult{Dir: workspace.Dir, JjVersion: self.Version(), GitVersion: evsVersionText(gitVersion),
		Settings: EvsJjSettingsOf(identity), Untested: self.Untested()}
	for _, setting := range result.Settings {
		if _, err := self.run(ctx, workspace.Dir, "config", "set", "--repo", "--ignore-working-copy", setting.Name, setting.Value); err != nil {
			return nil, err
		}
	}
	stale := "mutable() & ~::remote_bookmarks() & ~committer_email(exact:" + strconv.Quote(SidecarCommitterEmail(identity.ClientId)) + ")"
	// not --ignore-working-copy: rewriting the working copy's change under it would leave the workspace stale
	listed, err := self.run(ctx, workspace.Dir, "log", "--no-graph", "-r", stale, "-T", `change_id ++ "\n"`)
	if err != nil {
		return nil, err
	}
	if result.RestatedCount = len(strings.Fields(string(listed))); 0 < result.RestatedCount {
		if _, err := self.run(ctx, workspace.Dir, "metaedit", "--force-rewrite", "-r", stale); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// Clones url into dir, git beside jj (colocated), its first change already identity's, then sets the clone up. dir
// must not exist, or be empty. The clone is not bounded by CommandTimeout.
func (self *EvsJj) Clone(ctx context.Context, url string, dir string, identity *EvsJjIdentity) (*EvsJjSetupResult, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%w: a clone by a relative path", errInvalidSettings)
	}
	parent := filepath.Dir(dir)
	if _, _, err := self.checkGit(ctx, parent); err != nil {
		return nil, err
	}
	args := []string{"git", "clone", "--colocate"}
	for _, setting := range EvsJjSettingsOf(identity) {
		args = append(args, "--config", setting.Name+"="+setting.Value)
	}
	stderr := &evsJjOutput{maxByteCount: self.settings.OutputMaxByteCount}
	progress := io.Writer(stderr)
	if self.progress != nil {
		progress = io.MultiWriter(stderr, self.progress)
	}
	if err := self.command(ctx, parent, io.Discard, progress, append(args, "--", url, dir)...).Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: git clone: %w: %s", ErrEvsJjFailed, err, strings.TrimSpace(stderr.buffer.String()))
	}
	workspace, err := self.Workspace(ctx, dir)
	if err != nil {
		return nil, err
	}
	return self.Setup(ctx, workspace, identity)
}
