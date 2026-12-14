// LiveHarness: a real harness binary against a gateway, for the compute rota's per-release run (DESIGN-COMPUTE §14.10,
// §18's gateway row), where UR_CONFORMANCE_HARNESS names the binary. The run is the person's: `codex --profile ur
// exec <prompt>` under a temporary HOME holding the profile §8.8 gives `ur install-harness codex --gateway` to write
// (~/.codex/ur.config.toml: model_provider ur, the model, web_search disabled, the provider on the gateway's base URL
// with wire_api responses, external_web_access false, and a credential command), so the harness reaches the gateway
// through its own config, unchanged (R-CCTX-10). Until GW-M12-07's install lands, the profile is written here in §8.8's
// form, and its credential command is a script printing a token the caller minted for the run, in place of
// `ur gateway token --harness codex`, which needs the daemon.
//
// Claude Code uses UR_CONFORMANCE_CLAUDE_BINARY and the separate §8.8 settings file with an ephemeral run token
// supplied by its helper. UR_CONFORMANCE_CLAUDE_LAUNCHER selects the `ur claude` launch path. A missing binary
// reads open in the release ledger.

package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The environment variable naming the harness binary a live run runs.
const ConformanceHarnessEnv = "UR_CONFORMANCE_HARNESS"

// A separate pin lets the release host run both harnesses from the same test command.
const ConformanceClaudeBinaryEnv = "UR_CONFORMANCE_CLAUDE_BINARY"

// Optional ur binary for the Claude launcher mode.
const ConformanceClaudeLauncherEnv = "UR_CONFORMANCE_CLAUDE_LAUNCHER"

// What a live run reads, as the conformance ledger records a run: identifiers.
const (
	LiveResultPass = "pass"
	LiveResultFail = "fail"
	LiveResultOpen = "open"
)

// The live runner's settings (QD-702).
type LiveSettings struct {
	// How long the harness may take for its prompt: 10 minutes, past a remote model's slowest first token.
	RunTimeout time.Duration
	// How long --version may take: 30 seconds.
	VersionTimeout time.Duration
	// The most bytes of the harness's output a result keeps: 16 KiB.
	OutputByteCount int
	// The stream idle timeout the profile writes: §8.8's 300000 ms.
	StreamIdleTimeoutMillis int
}

// The defaults, the only place one is set.
func DefaultLiveSettings() *LiveSettings {
	return &LiveSettings{
		RunTimeout:              10 * time.Minute,
		VersionTimeout:          30 * time.Second,
		OutputByteCount:         16 * 1024,
		StreamIdleTimeoutMillis: 300000,
	}
}

// What a live run runs.
type LiveHarnessArgs struct {
	// The harness: codex or claude.
	Harness string
	// The native binary, or the harness's conformance environment variable when empty.
	Binary string
	// Optional ur launcher. Claude's temporary HOME holds the settings file the launcher loads.
	ClaudeLauncher string
	// A live Claude Code result is open if the configured binary reports a different version.
	ClaudeVersion string
	// The gateway's base URL, and a token minted for the run, which the profile's credential command prints.
	BaseUrl string
	Token   string
	// The canonical name the profile sets as the harness's model.
	Model string
	// What the harness is asked.
	Prompt string
	// Where the temporary HOME is made: a test's temporary directory.
	Directory string
	// Nil takes DefaultLiveSettings.
	Settings *LiveSettings
}

// What a live run read.
type LiveResult struct {
	// LiveResultPass, LiveResultFail or LiveResultOpen.
	Result string
	// What the binary's --version printed: the release the run got.
	Version string
	// Why it did not pass.
	Reason string
	// The harness's output, at most the settings' bytes, the end kept.
	Output string
}

// A live run (see the file header).
type LiveHarness struct {
	args     *LiveHarnessArgs
	settings *LiveSettings
}

// A live run over args.
func NewLiveHarness(args *LiveHarnessArgs) *LiveHarness {
	settings := args.Settings
	if settings == nil {
		settings = DefaultLiveSettings()
	}
	return &LiveHarness{args: args, settings: settings}
}

// The binary a run would run, and why it reads open where there is none.
func (self *LiveHarness) binary() (string, string) {
	env := ConformanceHarnessEnv
	if self.args.Harness == HarnessClaudeCode {
		env = ConformanceClaudeBinaryEnv
	}
	binary := self.args.Binary
	if binary == "" {
		binary = os.Getenv(env)
	}
	if binary == "" {
		return "", env + " names no " + self.args.Harness + " binary"
	}
	path, err := exec.LookPath(binary)
	if err != nil {
		return "", fmt.Sprintf("no %s binary runs at %q", self.args.Harness, binary)
	}
	return path, ""
}

// The end of output, at most the settings' bytes.
func (self *LiveHarness) tail(output []byte) string {
	if self.args.Token != "" {
		output = bytes.ReplaceAll(output, []byte(self.args.Token), []byte("[gateway token]"))
	}
	if len(output) <= self.settings.OutputByteCount {
		return string(output)
	}
	return string(output[len(output)-self.settings.OutputByteCount:])
}

// Runs the harness once (see the file header). Open where no binary runs; fail where the harness does not exit 0 or
// its profile cannot be written.
func (self *LiveHarness) Run(ctx context.Context) *LiveResult {
	binary, openReason := self.binary()
	if binary == "" {
		return &LiveResult{Result: LiveResultOpen, Reason: openReason}
	}
	if self.args.Harness == HarnessClaudeCode {
		return self.runClaude(ctx, binary)
	}
	if self.args.Harness != HarnessCodex {
		return &LiveResult{Result: LiveResultOpen, Reason: "no live run is built for " + self.args.Harness}
	}
	result := &LiveResult{}
	versionCtx, cancel := context.WithTimeout(ctx, self.settings.VersionTimeout)
	versionOutput, err := exec.CommandContext(versionCtx, binary, "--version").CombinedOutput()
	cancel()
	if err != nil {
		return &LiveResult{Result: LiveResultFail, Reason: fmt.Sprintf("--version: %v", err), Output: self.tail(versionOutput)}
	}
	result.Version = strings.TrimSpace(string(versionOutput))
	home := filepath.Join(self.args.Directory, "home")
	codexHome := filepath.Join(home, ".codex")
	if err := self.writeCodexProfile(home, codexHome); err != nil {
		return &LiveResult{Result: LiveResultFail, Version: result.Version, Reason: fmt.Sprintf("the profile: %v", err)}
	}
	workdir := filepath.Join(self.args.Directory, "work")
	if err := os.MkdirAll(workdir, 0o700); err != nil {
		return &LiveResult{Result: LiveResultFail, Version: result.Version, Reason: err.Error()}
	}
	runCtx, cancel := context.WithTimeout(ctx, self.settings.RunTimeout)
	defer cancel()
	command := exec.CommandContext(runCtx, binary, "--profile", "ur", "exec", "--skip-git-repo-check", self.args.Prompt)
	command.Dir = workdir
	command.Env = append(os.Environ(), "HOME="+home, "CODEX_HOME="+codexHome)
	output, err := command.CombinedOutput()
	result.Output = self.tail(output)
	if err != nil {
		result.Result, result.Reason = LiveResultFail, fmt.Sprintf("%s exited: %v", self.args.Harness, err)
		return result
	}
	result.Result = LiveResultPass
	return result
}

// Launches Claude through ur when configured. The native mode uses the same settings file and a loopback model.
func (self *LiveHarness) runClaude(ctx context.Context, binary string) *LiveResult {
	base, err := url.Parse(self.args.BaseUrl)
	if err != nil || base.Scheme != "http" || base.User != nil || base.Port() == "" || base.Path != "" || base.RawQuery != "" || base.Fragment != "" {
		return &LiveResult{Result: LiveResultFail, Reason: "Claude live conformance needs an HTTP loopback origin"}
	}
	ip, err := netip.ParseAddr(base.Hostname())
	if err != nil || !ip.IsLoopback() || self.args.Token == "" || self.args.Model == "" {
		return &LiveResult{Result: LiveResultFail, Reason: "Claude live conformance needs a loopback origin, a run token and a model"}
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return &LiveResult{Result: LiveResultFail, Reason: err.Error()}
	}
	home := filepath.Join(self.args.Directory, "home")
	workdir := filepath.Join(self.args.Directory, "work")
	if err := os.MkdirAll(workdir, 0o700); err != nil {
		return &LiveResult{Result: LiveResultFail, Reason: err.Error()}
	}
	const tokenEnv = "UR_CONFORMANCE_CLAUDE_GATEWAY_TOKEN"
	settingsPath, err := writeClaudeConformanceSettings(home, self.args.BaseUrl, self.args.Model, `printf '%s' "$`+tokenEnv+`"`)
	if err != nil {
		return &LiveResult{Result: LiveResultFail, Reason: fmt.Sprintf("the Claude settings: %v", err)}
	}
	env := []string{
		"HOME=" + home,
		"PATH=" + filepath.Dir(binary) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"CLAUDE_CONFIG_DIR=" + filepath.Join(home, ".claude"),
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
	}
	run := func(ctx context.Context, path string, env []string, args ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, path, args...)
		command.Dir, command.Env = workdir, env
		return command.CombinedOutput()
	}
	versionCtx, cancelVersion := context.WithTimeout(ctx, self.settings.VersionTimeout)
	versionOutput, err := run(versionCtx, binary, env, "--version")
	cancelVersion()
	if err != nil {
		return &LiveResult{Result: LiveResultFail, Reason: fmt.Sprintf("--version: %v", err), Output: self.tail(versionOutput)}
	}
	result := &LiveResult{Version: strings.TrimSpace(string(versionOutput))}
	if self.args.ClaudeVersion != "" {
		version, _, _ := strings.Cut(result.Version, " ")
		if version != self.args.ClaudeVersion {
			result.Result, result.Reason = LiveResultOpen, fmt.Sprintf("Claude reports %q, want pin %q", version, self.args.ClaudeVersion)
			return result
		}
	}
	commandPath, commandArgs := binary, []string{"--settings", settingsPath}
	if self.args.ClaudeLauncher != "" {
		launcher, err := exec.LookPath(self.args.ClaudeLauncher)
		if err != nil {
			result.Result, result.Reason = LiveResultOpen, "the ur claude launcher binary is unavailable"
			return result
		}
		commandPath, err = filepath.Abs(launcher)
		if err != nil {
			result.Result, result.Reason = LiveResultFail, err.Error()
			return result
		}
		commandArgs = []string{"claude"}
	}
	commandArgs = append(commandArgs, "--print", "--model", self.args.Model, "--", self.args.Prompt)
	runCtx, cancel := context.WithTimeout(ctx, self.settings.RunTimeout)
	defer cancel()
	output, err := run(runCtx, commandPath, append(env, tokenEnv+"="+self.args.Token), commandArgs...)
	result.Output = self.tail(output)
	if err != nil {
		result.Result, result.Reason = LiveResultFail, fmt.Sprintf("Claude exited: %v", err)
		return result
	}
	result.Result = LiveResultPass
	return result
}

// Renders the §8.8 settings fixture into a temporary home for the native CLI and launcher smoke modes.
func writeClaudeConformanceSettings(home, baseUrl, model, apiKeyHelper string) (string, error) {
	claudeDirectory := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDirectory, 0o700); err != nil {
		return "", err
	}
	data, err := json.Marshal(map[string]any{
		"apiKeyHelper": apiKeyHelper,
		"permissions":  map[string][]string{"deny": {"WebSearch"}},
		"env": map[string]string{
			"ANTHROPIC_BASE_URL":                       baseUrl,
			"ANTHROPIC_DEFAULT_OPUS_MODEL":             model,
			"ANTHROPIC_DEFAULT_SONNET_MODEL":           model,
			"ANTHROPIC_DEFAULT_HAIKU_MODEL":            model,
			"CLAUDE_CODE_MAX_CONTEXT_TOKENS":           "32768",
			"CLAUDE_CODE_ATTRIBUTION_HEADER":           "0",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
			"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS":   "1",
		},
	})
	if err != nil {
		return "", err
	}
	path := filepath.Join(claudeDirectory, "ur-settings.json")
	return path, os.WriteFile(path, data, 0o600)
}

// §8.8's Codex profile under home, its credential command a script printing the run's token.
func (self *LiveHarness) writeCodexProfile(home string, codexHome string) error {
	if self.args.BaseUrl == "" || self.args.Token == "" || self.args.Model == "" {
		return errors.New("a live run needs the gateway's base URL, a token and a model")
	}
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		return err
	}
	tokenCommand := filepath.Join(home, "ur-gateway-token")
	script := "#!/bin/sh\nprintf '%s' " + shellQuote(self.args.Token) + "\n"
	if err := os.WriteFile(tokenCommand, []byte(script), 0o700); err != nil {
		return err
	}
	profile := bytes.Buffer{}
	fmt.Fprintf(&profile, "model_provider = %s\n", tomlString("ur"))
	fmt.Fprintf(&profile, "model = %s\n", tomlString(self.args.Model))
	fmt.Fprintf(&profile, "web_search = %s\n", tomlString("disabled"))
	fmt.Fprintf(&profile, "\n[model_providers.ur]\n")
	fmt.Fprintf(&profile, "name = %s\n", tomlString("URnetwork compute"))
	fmt.Fprintf(&profile, "base_url = %s\n", tomlString(strings.TrimSuffix(self.args.BaseUrl, "/")+"/v1"))
	fmt.Fprintf(&profile, "wire_api = %s\n", tomlString("responses"))
	fmt.Fprintf(&profile, "stream_idle_timeout_ms = %d\n", self.settings.StreamIdleTimeoutMillis)
	fmt.Fprintf(&profile, "\n[model_providers.ur.capabilities]\nexternal_web_access = false\n")
	fmt.Fprintf(&profile, "\n[model_providers.ur.auth]\ncommand = %s\nargs = []\n", tomlString(tokenCommand))
	return os.WriteFile(filepath.Join(codexHome, "ur.config.toml"), profile.Bytes(), 0o600)
}

// A TOML basic string.
func tomlString(value string) string {
	return strconv.Quote(value)
}

// A POSIX shell single-quoted word.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
