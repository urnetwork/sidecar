//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A managed desktop process (§46.6–7). The host supplies the absolute
// executable discovered on the person's Connect tap, never command text.
// Only the release's checked codec knows its account option names and
// headless stream representation. No shell, home-file read or API client
// participates. Installing or deleting a plan container is not a desktop
// operation.
package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/creack/pty"
)

// The version-specific part of live conformance. There is deliberately
// no default for an untested release. Authenticate is true only for an
// in-person Connect on this computer. Account returns the named fields
// of agy's own account and model options, never a configuration file.
type GooglePlanCodec interface {
	Release([]byte) (GooglePlanRelease, error)
	Account(ctx context.Context, acp io.ReadWriteCloser, authenticate bool) (*GooglePlanAccount, error)
	ReadOnly(ctx context.Context, stream io.ReadWriteCloser, task string) (string, error)
}

// A checked absolute path and isolated per-run work area on a computer.
type googlePlanDesktop struct {
	binary   string
	work     string
	home     string
	codec    GooglePlanCodec
	maxBytes int
}

// Create a desktop driver only for a tested release and a real executable.
// Executable discovery is the harness inventory's existing file-only step.
func NewGooglePlanDesktop(binary, work string, codec GooglePlanCodec) (GooglePlanRuntime, error) {
	if !googlePlanReleaseEnabled {
		return nil, ErrPlanSigninDark
	}
	if codec == nil || !filepath.IsAbs(binary) || !filepath.IsAbs(work) {
		return nil, ErrGooglePlanMachine
	}
	path, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return nil, ErrGooglePlanMachine
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0002 != 0 {
		return nil, ErrGooglePlanMachine
	}
	root, err := filepath.EvalSymlinks(work)
	if err != nil {
		return nil, ErrGooglePlanMachine
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, ErrGooglePlanMachine
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil || root == home || root == "/" {
		return nil, ErrGooglePlanMachine
	}
	return &googlePlanDesktop{binary: path, work: root, home: home, codec: codec, maxBytes: DefaultGooglePlanSettings().FrameMaxByteCount}, nil
}

// Use an explicit environment. In particular no credentials, daemon
// control capability, provider API keys or shell startup variables pass.
func (self *googlePlanDesktop) command(ctx context.Context, folder string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, self.binary, args...)
	cmd.Dir = folder
	cmd.Env = []string{"HOME=" + self.home}
	for _, key := range []string{"PATH", "USER", "LANG", "LC_ALL", "TMPDIR", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	return cmd
}

// A bounded stdout capture. Standard error is never forwarded or logged.
func (self *googlePlanDesktop) output(ctx context.Context, args ...string) ([]byte, error) {
	command := self.command(ctx, self.work, args...)
	output, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return nil, ErrGooglePlanProtocol
	}
	data, err := io.ReadAll(io.LimitReader(output, int64(self.maxBytes)+1))
	if err != nil || len(data) > self.maxBytes {
		command.Process.Kill()
		command.Wait()
		return nil, ErrGooglePlanProtocol
	}
	if err := command.Wait(); err != nil {
		return nil, ErrGooglePlanProtocol
	}
	return data, nil
}

// Resolve the exact release through its conformance record before use.
func (self *googlePlanDesktop) Probe(ctx context.Context) (GooglePlanRelease, error) {
	data, err := self.output(ctx, "--version")
	if err != nil {
		return GooglePlanRelease{}, ErrGooglePlanVersion
	}
	return self.codec.Release(data)
}

// The usage operation never opens a login or a settings file.
func (self *googlePlanDesktop) Usage(ctx context.Context, args []string) ([]byte, error) {
	if !slices.Equal(args, []string{"usage", "--json"}) {
		return nil, ErrGooglePlanProtocol
	}
	return self.output(ctx, args...)
}

// A desktop install is exclusively the computer owner's operation.
func (self *googlePlanDesktop) InstallPlanContainer(context.Context, int64) error {
	return ErrGooglePlanMachine
}

// Disconnect must not log the user out of their own desktop program.
func (self *googlePlanDesktop) DeletePlanContainer(context.Context) error {
	return ErrGooglePlanMachine
}

// Never run over the entire home directory or root. An empty request
// gets a new isolated directory rather than the daemon's working folder.
func (self *googlePlanDesktop) Folder(ctx context.Context, run Id, folder string) (string, error) {
	if ctx.Err() != nil || run == (Id{}) {
		return "", ErrGooglePlanMachine
	}
	if folder == "" {
		folder = filepath.Join(self.work, run.String())
		if err := os.Mkdir(folder, 0700); err != nil {
			return "", ErrGooglePlanMachine
		}
	}
	if !filepath.IsAbs(folder) {
		return "", ErrGooglePlanMachine
	}
	resolved, err := filepath.EvalSymlinks(folder)
	if err != nil || resolved == "/" || resolved == self.home {
		return "", ErrGooglePlanMachine
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", ErrGooglePlanMachine
	}
	return resolved, nil
}

// The process and its two private streams. No child can keep a session
// open by retaining one of the pipes after cancellation.
type googlePlanStdio struct {
	io.ReadCloser
	io.WriteCloser
	cmd  *exec.Cmd
	once sync.Once
}

// Release the process at idle, shutdown or conformance failure.
func (self *googlePlanStdio) Close() error {
	self.once.Do(func() {
		self.WriteCloser.Close()
		self.ReadCloser.Close()
		self.cmd.Process.Kill()
		self.cmd.Wait()
	})
	return nil
}

// Start without a shell, inheriting only the three explicit streams.
func googlePlanStartStdio(cmd *exec.Cmd) (io.ReadWriteCloser, error) {
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, ErrGooglePlanProtocol
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, ErrGooglePlanProtocol
	}
	if cmd.Start() != nil {
		input.Close()
		output.Close()
		return nil, ErrGooglePlanProtocol
	}
	return &googlePlanStdio{ReadCloser: output, WriteCloser: input, cmd: cmd}, nil
}

// Only the two ACP invocations allowed by a machine's sandbox setting.
func (self *googlePlanDesktop) Start(ctx context.Context, args []string) (io.ReadWriteCloser, error) {
	if !slices.Equal(args, []string{"acp"}) && !slices.Equal(args, []string{"acp", "--sandbox"}) {
		return nil, ErrGooglePlanProtocol
	}
	return googlePlanStartStdio(self.command(ctx, self.work, args...))
}

// The one fallback runs only in plan mode with its own terminal sandbox.
func (self *googlePlanDesktop) ReadOnlyTask(ctx context.Context, args []string, folder, task string) (string, error) {
	if !slices.Equal(args, []string{"-p", "--output-format", "stream-json", "--input-format", "stream-json", "--mode", "plan", "--sandbox"}) {
		return "", ErrGooglePlanProtocol
	}
	stream, err := googlePlanStartStdio(self.command(ctx, folder, args...))
	if err != nil {
		return "", err
	}
	defer stream.Close()
	return self.codec.ReadOnly(ctx, stream, task)
}

// The checked profile speaks ACP to learn the signed-in account or to
// initiate agy's own interactive Google authentication.
func (self *googlePlanDesktop) account(ctx context.Context, authenticate bool) (*GooglePlanAccount, error) {
	session, err := self.Start(ctx, []string{"acp", "--sandbox"})
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return self.codec.Account(ctx, session, authenticate)
}

// Only agy can open Google's browser and use its own credentials.
func (self *googlePlanDesktop) LocalSignIn(ctx context.Context) (*GooglePlanAccount, error) {
	return self.account(ctx, true)
}

// A single private terminal for agy acp --login. Its only upstream value
// is an HTTPS address. All other terminal output is discarded.
type googlePlanPty struct {
	host     *googlePlanDesktop
	terminal *os.File
	command  *exec.Cmd
	address  string
	done     chan error
	once     sync.Once
}

// The login spans two distinct requests. The first request controls
// discovery only. The machine owns closing the PTY from that point on.
func (self *googlePlanDesktop) LoginTerminal(ctx context.Context, args []string) (GooglePlanLogin, error) {
	if !slices.Equal(args, []string{"acp", "--login"}) {
		return nil, ErrGooglePlanProtocol
	}
	cmd := self.command(context.WithoutCancel(ctx), self.work, args...)
	terminal, err := pty.Start(cmd)
	if err != nil {
		return nil, ErrGooglePlanProtocol
	}
	flow := &googlePlanPty{host: self, terminal: terminal, command: cmd, done: make(chan error, 1)}
	go func() { flow.done <- cmd.Wait() }()
	address := make(chan string, 1)
	go func() {
		address <- googlePlanReadAddress(terminal, self.maxBytes)
		io.Copy(io.Discard, terminal)
	}()
	select {
	case target := <-address:
		if target != "" {
			flow.address = target
			return flow, nil
		}
	case <-ctx.Done():
	}
	flow.Close()
	return nil, ErrPlanSigninRefused
}

// Take only a complete printed address from the bounded terminal input.
// A terminal escape, a different issuer or a credential refuses the step.
func googlePlanReadAddress(reader io.Reader, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	bounded := &io.LimitedReader{R: reader, N: int64(maxBytes) + 1}
	lines := bufio.NewReaderSize(bounded, maxBytes+1)
	for bounded.N > 0 || lines.Buffered() > 0 {
		line, err := lines.ReadSlice('\n')
		if err != nil || len(line) > maxBytes || bounded.N == 0 && lines.Buffered() == 0 {
			return ""
		}
		for _, field := range bytes.Fields(line) {
			if !bytes.HasPrefix(field, []byte("https://")) {
				continue
			}
			word := string(field)
			if googlePlanSignInUrl(word) && !strings.ContainsRune(word, '\x1b') {
				return word
			}
			return ""
		}
	}
	return ""
}

// Only the verified presentation leaves this terminal.
func (self *googlePlanPty) Address() string { return self.address }

// The machine has consumed the relay before this write. After completion,
// inspect only the new ACP account option over a fresh private pipe.
func (self *googlePlanPty) Send(ctx context.Context, code string) (*GooglePlanAccount, error) {
	if !googlePlanCode(code) {
		return nil, ErrPlanSigninRefused
	}
	line := append([]byte(code), '\n')
	defer clear(line)
	if n, err := self.terminal.Write(line); err != nil || n != len(line) {
		return nil, ErrPlanSigninRefused
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-self.done:
		if err != nil {
			return nil, ErrPlanSigninRefused
		}
	}
	return self.host.account(ctx, false)
}

// Terminate only this flow. Its waiter always reaps the child.
func (self *googlePlanPty) Close() {
	self.once.Do(func() {
		self.terminal.Close()
		// Kill is idempotent here. Wait already owns reaping the child.
		self.command.Process.Kill()
	})
}
