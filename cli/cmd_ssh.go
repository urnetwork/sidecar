package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"
	"golang.org/x/term"

	"github.com/urnetwork/sidecar"
)

// Both spellings select the same authenticated control. Nobody starts
// a host listener or another SSH implementation from these commands.
func init() {
	const usage = " <host> [--user=<user>] [--network=<net>] [<command>]"
	registerUrCommand(&urCommand{name: "ssh", usage: "  ur ssh" + usage, summary: "open a verified agents’ enclave terminal or run one command", run: runUrSsh})
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{words: []string{"ssh"}, usage: "  ur enclave ssh" + usage, run: runUrEnclaveSsh})
}

// The network suffix and --network are mutually exclusive. Editor,
// proxy and local key-agent operations have no implementation here.
func urSshSelection(host, user, network string) (string, string, string, error) {
	name, suffix, qualified := strings.Cut(host, ".")
	if user == "" {
		user = "agent"
	}
	if user != "root" && user != "agent" || !utf8.ValidString(host) || name == "" || name == "agent" || name == "config" || name == "known-hosts" ||
		strings.HasPrefix(name, "-") || strings.ContainsAny(host+network, "/\\ \t\r\n\x00") || qualified && (suffix == "" || network != "") {
		return "", "", "", sidecar.ErrSshCommandRefused
	}
	if qualified {
		network = suffix
	}
	return name, user, network, nil
}

// Preserve which review label the command used.
func runUrSsh(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrSshAs(ctx, cli, options, "ur ssh")
}

// Both spellings enter the same agent-only command policy.
func runUrEnclaveSsh(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrSshAs(ctx, cli, options, "ur enclave ssh")
}

// A controlling terminal always supplies the person's confirmation.
// A command string is one exact argument, never joined shell fragments.
func runUrSshAs(ctx context.Context, cli *urCli, options docopt.Opts, tool string) error {
	host, _ := options.String("<host>")
	requested, _ := options.String("--user")
	selected, _ := options.String("--network")
	command, _ := options.String("<command>")
	name, user, network, err := urSshSelection(host, requested, selected)
	if err != nil || cli.container || !utf8.ValidString(command) || command == "" && options["<command>"] != nil {
		return sidecar.ErrSshCommandRefused
	}
	var tty urTty
	noninteractive := command != "" && user == "agent"
	if !noninteractive {
		tty, err = cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
	}
	dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	if noninteractive {
		done, err := urSshRun(ctx, cli, client, &sidecar.DaemonSshRunParams{Host: name, Network: network, Tool: tool, Command: command})
		if err != nil || done {
			return err
		}
		tty, err = cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
	}
	remote := &urHarnessAttach{client: client, view: &urHarnessView{cli: cli, network: network, person: true}}
	terminal := &urSshTerminal{tty: tty, remote: remote}
	if command == "" {
		terminal.reader, terminal.input, terminal.output, err = urFileSurface(tty)
		if err != nil {
			return err
		}
		terminal.cols, terminal.rows, err = term.GetSize(terminal.output)
		if err != nil || !terminal.validSize() {
			return errUrNoTty
		}
	}
	if err := terminal.open(ctx, name, user, command); err != nil {
		return err
	}
	if command == "" {
		attrs, err := term.MakeRaw(terminal.input)
		if err != nil {
			return err
		}
		defer term.Restore(terminal.input, attrs)
	}
	return terminal.stream(ctx)
}

// A bounded idle poll also observes resizes with no keyboard input.
type urSshSettings struct{ TerminalPollInterval time.Duration }

// The native terminal's idle refresh period.
func defaultUrSshSettings() *urSshSettings {
	return &urSshSettings{TerminalPollInterval: 25 * time.Millisecond}
}

// A raw terminal has exactly one reader. A noninteractive command
// never enters raw mode and has no terminal input reader.
type urSshTerminal struct {
	tty           urTty
	remote        *urHarnessAttach
	reader        *bufio.Reader
	input, output int
	cols, rows    int
}

// Sizes that the receiver can set without truncation.
func (self *urSshTerminal) validSize() bool {
	return self.cols > 0 && self.rows > 0 && self.cols <= 65535 && self.rows <= 65535
}

// Escape every reviewed field. Nothing from the peer may move the
// cursor, overwrite a warning or edit the command shown for approval.
func (self *urSshTerminal) open(ctx context.Context, name, user, command string) error {
	request := map[string]any{"host": name, "user": user}
	if command == "" {
		if !self.validSize() {
			return errUrNoTty
		}
		request["cols"], request["rows"] = self.cols, self.rows
	} else {
		request["command"] = command
	}
	result, err := self.remote.request(ctx, "ssh_preview", request)
	if err != nil {
		return err
	}
	r := result.SshReview
	if r == nil || r.Reference == "" || r.Network == "" || r.EnclaveId == "" || r.Host != name || r.Incarnation == 0 ||
		r.User != user || r.Command != command || int(r.Cols) != self.cols || int(r.Rows) != self.rows || !strings.HasPrefix(r.Fingerprint, "SHA256:") {
		return sidecar.ErrSshCommandRefused
	}
	var prompt strings.Builder
	fmt.Fprintf(&prompt, "Connect as %s to %+q?\nNetwork %+q\nEnclave %+q, incarnation %d\nHost key %+q\n", user, name, r.Network, r.EnclaveId, r.Incarnation, r.Fingerprint)
	if user == "root" {
		prompt.WriteString("Root can change the measured guest outside the agents’ container.\n")
	}
	if command != "" {
		fmt.Fprintf(&prompt, "Run %+q\n", command)
	} else {
		fmt.Fprintf(&prompt, "Shell %d by %d\n", self.cols, self.rows)
	}
	prompt.WriteString("Confirm this one operation [y/N] ")
	if _, err := io.WriteString(self.tty, prompt.String()); err != nil {
		return err
	}
	read := self.tty.readLine
	if user == "root" {
		read = func() (string, error) { return sidecar.AwaitRootLogin(self.tty.readLine) }
	}
	answer, err := read()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		return sidecar.ErrSshCommandRefused
	}
	confirmation := &sidecar.HarnessRemoteKeyConfirmation{Reference: r.Reference, Confirmed: true}
	if user == "root" {
		result, err = self.openRoot(ctx, confirmation)
	} else {
		result, err = self.remote.request(ctx, "ssh_open", confirmation)
	}
	if err != nil {
		return err
	}
	if result.View == "" {
		return sidecar.ErrSshCommandRefused
	}
	self.remote.handle = result.View
	return nil
}

// Opens the reviewed login as root. ur daemon asks for this computer's unlock first, or for the person's key where it has
// none, whatever was typed here: another program could have answered for them.
func (self *urSshTerminal) openRoot(ctx context.Context, confirmation *sidecar.HarnessRemoteKeyConfirmation) (*sidecar.HarnessRemoteReply, error) {
	if _, err := io.WriteString(self.tty, "Now unlock this computer, or touch your approval key.\n"); err != nil {
		return nil, err
	}
	if daemon, ok := self.remote.client.(interface{ DaemonPid() int }); ok {
		defer urHarnessUnlockOnTerminal(ctx, daemon.DaemonPid())()
	}
	reply, err := self.remote.requestUnbound(ctx, self.remote.handle, "ssh_open", confirmation)
	return reply, urSshRootError(err, runtime.GOOS)
}

// Why there was no login as root, by the unlock's reason, where urUnlockReasonWords speaks of a login on a site.
var urSshRootWords = map[sidecar.PersonUnlockReason]string{
	sidecar.PersonUnlockUnsupported: "ur can't ask for this computer's unlock here",
	sidecar.PersonUnlockChanged:     "the cloud computer or its settings changed while you were asked: try again",
	sidecar.PersonUnlockOtherAsked:  "another program asked for your unlock at the same moment, so ur took neither",
	sidecar.PersonUnlockNeverAsks:   "this computer is set to allow it without asking you",
	sidecar.PersonUnlockKeyLocked:   "your key takes no more tries: unlock it first",
	sidecar.PersonUnlockKeysLost:    "a network has lost its keys on this computer: open it again or start it new first",
}

// err, with words for a login as root that ur daemon refused, and what the person can do where this computer has
// nothing to ask them with.
func urSshRootError(err error, goos string) error {
	refused := (*sidecar.DaemonRpcError)(nil)
	if !errors.As(err, &refused) {
		return err
	}
	refusal, ok := sidecar.HarnessLinkRefusalIn(refused.Message)
	if !ok {
		return err
	}
	unlock, _ := strings.CutPrefix(refusal.Reason, sidecar.HarnessLinkUnlockPrefix)
	reason := sidecar.PersonUnlockReason(unlock)
	words := urSshRootWords[reason]
	if words == "" {
		words = urUnlockReasonWords[reason]
	}
	if words == "" {
		words = "this computer was not unlocked"
	}
	ways := &strings.Builder{}
	for _, way := range reason.Ways(false) {
		if way == sidecar.PersonUnlockWayBrowser {
			// no other device answers for a login from this one
			continue
		}
		if line := urUnlockWayWords(way, goos); line != "" {
			ways.WriteString("\n  - " + line)
		}
	}
	if ways.Len() == 0 {
		return fmt.Errorf("no login as root: %s: %w", words, sidecar.ErrSshCommandRefused)
	}
	return fmt.Errorf("no login as root: %s, and each one needs your yes (%w). What you can do:%s\n  - log in without --user root: that asks for no unlock",
		words, sidecar.ErrSshCommandRefused, ways)
}

// Return the status of this exact accepted command. A lost stream
// cannot distinguish an interrupted command from a lost result.
func (self *urSshTerminal) stream(ctx context.Context) error {
	interval := defaultUrSshSettings().TerminalPollInterval
	for ctx.Err() == nil {
		reply, err := self.remote.request(ctx, "ssh_read", nil)
		if err != nil {
			return err
		}
		event := reply.SshEvent
		wait := interval
		if event != nil {
			if event.Exit != nil {
				if len(event.Data) != 0 || event.Stderr || *event.Exit > 255 {
					return sidecar.ErrSshCommandRefused
				}
				if *event.Exit == 0 {
					return nil
				}
				return &urExitError{code: int(*event.Exit), err: fmt.Errorf("remote command exited with status %d", *event.Exit)}
			}
			if len(event.Data) == 0 {
				return sidecar.ErrSshCommandRefused
			}
			out := io.Writer(self.tty)
			if self.reader == nil {
				out = self.remote.view.cli.stdout
				if event.Stderr {
					out = self.remote.view.cli.stderr
				}
			}
			n, err := out.Write(event.Data)
			if err != nil {
				return err
			}
			if n != len(event.Data) {
				return io.ErrShortWrite
			}
			wait = 0
		}
		if self.reader != nil {
			if err := self.poll(ctx, wait); err != nil {
				return err
			}
		} else if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return ctx.Err()
}

// The one control loop serializes input, resize and reads. It does not
// leave a goroutine blocked on the person's tty after the peer exits.
func (self *urSshTerminal) poll(ctx context.Context, wait time.Duration) error {
	cols, rows, err := term.GetSize(self.output)
	if err != nil {
		return err
	}
	if self.cols != cols || self.rows != rows {
		self.cols, self.rows = cols, rows
		if !self.validSize() {
			return errUrNoTty
		}
		if _, err := self.remote.request(ctx, "ssh_resize", map[string]int{"cols": cols, "rows": rows}); err != nil {
			return err
		}
	}
	if self.reader.Buffered() == 0 {
		ready, err := urFileInputReady(self.input, wait)
		if err != nil || !ready {
			return err
		}
	}
	var input [8192]byte
	n, err := self.reader.Read(input[:])
	if n > 0 {
		_, sendErr := self.remote.request(ctx, "ssh_write", map[string][]byte{"data": input[:n]})
		clear(input[:n])
		if sendErr != nil {
			return sendErr
		}
	}
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// A remote command's text without what could move the person's cursor or
// restyle their terminal. Line breaks and tabs stay.
func urCommandText(data string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && urSearchUnsafeRune(r) {
			return utf8.RuneError
		}
		return r
	}, data)
}

// Writes one stream of a remote command whole, or fails.
func urWriteCommandOutput(out io.Writer, data string) error {
	data = urCommandText(data)
	n, err := io.WriteString(out, data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// Only a positive no-run reply can offer the independent local UI.
// Loss of a command reply cannot result in a second invocation.
func urSshRun(ctx context.Context, cli *urCli, client interface {
	Call(context.Context, string, any, bool, any) error
}, in *sidecar.DaemonSshRunParams) (bool, error) {
	var reply sidecar.DaemonSshRunReply
	if err := client.Call(ctx, sidecar.DaemonMethodSshRun, in, false, &reply); err != nil {
		return true, err
	}
	if reply.NeedsTerminal && reply.Result == nil {
		return false, nil
	}
	result := reply.Result
	if result == nil || reply.NeedsTerminal {
		return true, sidecar.ErrSshCommandRefused
	}
	if err := urWriteCommandOutput(cli.stdout, result.Stdout); err != nil {
		return true, err
	}
	if err := urWriteCommandOutput(cli.stderr, result.Stderr); err != nil {
		return true, err
	}
	if result.Truncated {
		if err := urWriteCommandOutput(cli.stderr, "\nCommand output was truncated.\n"); err != nil {
			return true, err
		}
	}
	if result.TimedOut {
		return true, errors.New("the guest stopped the command at its time limit")
	}
	if result.ExitCode > 0 {
		code := int(result.ExitCode)
		if code < 1 || code > 255 {
			code = urExitFailed
		}
		return true, &urExitError{code: code, err: fmt.Errorf("remote command exited with status %d", result.ExitCode)}
	}
	return true, nil
}
