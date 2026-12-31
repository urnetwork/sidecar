// ur bash here (DESIGN-COMPUTE §61): the shell runs in this process, so that /tmp is read
// with the caller's own rights, and the network's files come from the daemon, which judges
// each call by the process that makes it (daemon_script.go).
//
//	/evs   package scriptevs, one daemon call for each listing, version, part of a file and save.
//	       The first change in a git repo's folder, and the first git command in any, makes the
//	       folder's working copy, which the daemon's git.run clones (cmd_bash_git.go)
//	/tmp   the computer's own folder, held to it by the system (bash.LocalFiles)
//	curl   package curl, over the daemon's web mode, which sends each request itself (web_request_daemon.go). To this
//	       computer and its network a person's curl connects here, once the daemon has said that a person asks
//	ur     every command of ur, by itself or after ur, run by this same command line with the
//	       script's streams. It has no other files than the script: a word that names one of
//	       /tmp is given by its whole name on the computer, one of /evs as the ur:// url it
//	       stands for where the command takes one, and one of the computer's is refused. The
//	       process itself stands in /tmp, so that a name without a folder means one there
package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
	"github.com/urnetwork/sidecar/scriptevs"
	"github.com/urnetwork/sidecar/urbash"
)

// How a script asks a person for a value, which only an enclave can take (§37.16).
const urStandInMark = "⟦ask:"

// Commands of ur that mean nothing in a script: programs' own ends of a protocol, and the
// daemon itself.
var urScriptLeftOut = []string{"app-daemon", "bash", "daemon", "git-credential", "git-hook", "hook", "lfs-agent", "mcp", "native-host"}

// Commands of ur whose plain name is a Unix command's in a script. ur <name> is ours.
var urScriptUnixNames = []string{"cat", "find", "grep", "history", "id", "install", "logout", "ls", "mount", "rg"}

// Where a script is told to look for what isn't here.
var urScriptHints = map[string]string{
	"wget": "ur bash has no wget; curl -LO <url> gets a file, and fetch <url> the text of a page",
	"scp":  "ur bash has no scp; share add <path> gives somebody a file", "rsync": "ur bash has no rsync; cp -r copies a folder, and share add <path> gives somebody a file",
	"gh": "ur bash has no gh; connections ls lists the person's accounts at other services", "ssh": "ur ssh opens a terminal on the person's own device or enclave",
}

func init() {
	for _, name := range []string{"python", "python3", "pip", "pip3", "node", "npm", "npx", "docker", "make", "gcc", "cargo", "apt", "apt-get", "brew", "sudo", "ps", "kill", "systemctl", "psql"} {
		urScriptHints[name] = "ur bash starts no program; ur bash --enclave runs one on a machine of yours"
	}
}

func runUrBashHere(ctx context.Context, cli *urCli, parsed *urBashArgs) int {
	script, name, isFile, err := cli.scriptOf(parsed)
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur bash: %s\n", err)
		return urExitUsage
	}
	if script == "" && !parsed.hasScript {
		fmt.Fprint(cli.stderr, urBashUsage)
		return urExitUsage
	}
	if strings.Contains(script, urStandInMark) {
		fmt.Fprintln(cli.stderr, "ur bash: a value that only you type goes to an enclave; use ur bash --enclave")
		return urExitUsage
	}
	folder := cmp.Or(cli.settings.ScriptTemporary, urScriptTemporary())
	temporary, err := bash.NewLocalFiles(folder)
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur bash: %s\n", err)
		return urExitFailed
	}
	defer temporary.Close()
	if cli.settings.ScriptTemporary == "" {
		// for the commands of ur, whose names without a folder are the process's
		dir := urScriptFolder(folder)
		if err := os.Chdir(folder); err != nil {
			fmt.Fprintf(cli.stderr, "ur bash: %s\n", err)
			return urExitFailed
		}
		return cli.runScript(ctx, parsed, name, script, isFile, temporary, folder, dir)
	}
	return cli.runScript(ctx, parsed, name, script, isFile, temporary, folder, cmp.Or(cli.settings.ScriptFolder, "/tmp"))
}

// Runs a script's text from one of its folders.
func (self *urCli) runScript(ctx context.Context, parsed *urBashArgs, name string, script string, isFile bool, temporary bash.Files, folder string, dir string) int {
	say := func(text string) { fmt.Fprintf(self.stderr, "bash: %s\n", text) }
	session := self.newScript(parsed.network, folder, say)
	settings, environment := bash.DefaultSettings(), self.settings.ScriptEnvironment
	settings.RunTimeout = self.settings.ScriptTimeout
	if environment == nil {
		environment = map[string]string{"HOME": "/tmp", "PATH": "/usr/bin", "LANG": "C.UTF-8"}
	}
	status, err := urbash.Run(ctx, &urbash.Args{
		Evs: session.evs, Mail: &urScriptMail{cli: self, network: parsed.network}, Temporary: temporary, Dir: dir, Env: environment,
		Commands: session.commands(), HasHeader: sidecar.ToolTableHasHeader, Missing: session.missing, Now: self.scriptNow(), Zone: cmp.Or(self.settings.ScriptZone, time.Local), BashSettings: settings,
		Say: say, MakeRepo: "ur repo create", Name: name, Words: parsed.words, IsFile: isFile, Stdin: self.stdin, Stdout: self.stdout, Stderr: self.stderr,
	}, script)
	if crash := (*bash.CrashError)(nil); errors.As(err, &crash) {
		fmt.Fprintf(self.stderr, "ur bash: %s%s\n", err, self.keepScriptCrash(crash))
	} else if err != nil && ctx.Err() == nil {
		fmt.Fprintf(self.stderr, "ur bash: %s\n", err)
	}
	session.noteMissing(ctx)
	return status
}

// Under <state>/log, the last fault of ur bash itself at this computer's terminals.
const urScriptCrashFileName = "ur-bash-crash.txt"

// Writes what failed beside the daemon's log, since a terminal has none of its own, and answers the words that name the
// file, "" where it couldn't be written.
func (self *urCli) keepScriptCrash(crash *bash.CrashError) string {
	if self.stateDirectory == nil {
		return ""
	}
	state, err := self.stateDirectory(self.instance)
	if err != nil {
		return ""
	}
	name := filepath.Join(state, urDaemonLogDirectoryName, urScriptCrashFileName)
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return ""
	}
	if err := os.WriteFile(name, []byte(crash.Report+"\n"), 0o600); err != nil {
		return ""
	}
	return ". What failed is in " + name
}

// The script's text and the name its messages begin with: the word itself, the file it
// names, or the standard input. isFile is for the last two.
func (self *urCli) scriptOf(parsed *urBashArgs) (script string, name string, isFile bool, err error) {
	limit := int64(bash.DefaultSettings().ScriptByteCount)
	switch {
	case parsed.isText:
		return parsed.script, parsed.name, false, nil
	case parsed.hasScript:
		file, err := os.Open(parsed.script)
		if err != nil {
			// a script of more than a word is no file's name
			if !strings.ContainsAny(parsed.script, " \n;|&$") && strings.ContainsAny(parsed.script, "/.") {
				return "", "", false, fmt.Errorf("%s: no such file", parsed.script)
			}
			return parsed.script, parsed.name, false, nil
		}
		defer file.Close()
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			return parsed.script, parsed.name, false, nil
		}
		content, err := io.ReadAll(io.LimitReader(file, limit+1))
		return string(content), parsed.script, true, err
	case self.stdinIsTerminal != nil && self.stdinIsTerminal():
		return "", "", false, nil
	}
	content, err := io.ReadAll(io.LimitReader(self.stdin, limit+1))
	return string(content), parsed.name, true, err
}

// The computer's own folder for temporary files.
func urScriptTemporary() string {
	if runtime.GOOS == "windows" {
		return os.TempDir()
	}
	return "/tmp"
}

// Where a script starts: the caller's folder where that is in /tmp, else /tmp.
func urScriptFolder(temporary string) string {
	current, err := os.Getwd()
	if err != nil {
		return "/tmp"
	}
	resolved, err := filepath.EvalSymlinks(temporary)
	if err != nil {
		return "/tmp"
	}
	if current, err = filepath.EvalSymlinks(current); err != nil {
		return "/tmp"
	}
	below, err := filepath.Rel(resolved, current)
	if err != nil || below == ".." || strings.HasPrefix(below, ".."+string(filepath.Separator)) {
		return "/tmp"
	}
	return path.Join("/tmp", filepath.ToSlash(below))
}

// The bundled commands of one script.
type urScript struct {
	cli     *urCli
	network string
	evs     *scriptevs.Evs
	// Where /tmp is on the computer.
	folder string
	// Whom the window out is kept for from one request of curl's to the next.
	webKeep sidecar.Id

	stateLock sync.Mutex
	// Each time a command was missing, by the name the script gave.
	missingNames []string
}

// A script of one network, with the files that it has there. folder is its /tmp. say tells the caller something beside the
// output.
func (self *urCli) newScript(network string, folder string, say func(text string)) *urScript {
	script := &urScript{cli: self, network: network, folder: folder, webKeep: sidecar.NewId()}
	script.evs = &scriptevs.Evs{
		Network: network, Ask: self.confirmScriptChanges, Say: say,
		Call: func(ctx context.Context, method string, params any, result any) error {
			return self.callDaemon(ctx, method, params, false, result)
		},
		Copy: func(ctx context.Context, repoId sidecar.Id) error {
			_, err := script.copyOf(ctx, repoId)
			return err
		},
	}
	return script
}

func (self *urScript) commands() map[string]bash.Command {
	commands := map[string]bash.Command{"ur": func(ctx context.Context, call *bash.Call) int { return self.run(ctx, call, call.Args) }}
	for name := range urCommands {
		if slices.Contains(urScriptLeftOut, name) || slices.Contains(urScriptUnixNames, name) {
			continue
		}
		commands[name] = func(ctx context.Context, call *bash.Call) int {
			return self.run(ctx, call, append([]string{name}, call.Args...))
		}
	}
	commands["rg"] = func(ctx context.Context, call *bash.Call) int {
		if slices.ContainsFunc(call.Args, func(word string) bool { return strings.HasPrefix(word, "ur://") }) {
			// it names what only the network's own index has
			return self.run(ctx, call, append([]string{"rg"}, call.Args...))
		}
		return bash.Rg(ctx, call)
	}
	commands["curl"] = urbash.CurlCommand(&urbash.CurlArgs{Sender: self.webSender(), Address: self.evs.AddressName})
	return commands
}

// What sends curl's requests: the daemon, and for this computer and its network the caller itself.
func (self *urScript) webSender() curl.Sender {
	return &scriptevs.WebSender{Exchange: self.exchange, MayDial: self.mayDial}
}

// Has the daemon send one request of curl's, over a session of its own.
func (self *urScript) exchange(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error) {
	client, err := self.cli.connectDaemon(ctx, self.cli.hello(sidecar.DaemonModeWeb), nil)
	if err != nil {
		return nil, err
	}
	return client.WebExchange(ctx, self.network, self.webKeep, request)
}

// Asks the daemon whether a person runs the script, whose curl may reach this computer and its network.
func (self *urScript) mayDial(ctx context.Context, host string) error {
	client, err := self.cli.connectDaemon(ctx, self.cli.hello(sidecar.DaemonModeWeb), nil)
	if err != nil {
		return err
	}
	return client.WebMayDial(ctx, self.network, host)
}

func (self *urScript) missing(name string) string {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.missingNames = append(self.missingNames, name)
	}()
	return urScriptHints[path.Base(name)]
}

// Commands that take a ur:// url where they take a file or a repo.
var urScriptUrlCommands = []string{"git", "jj", "open", "rg", "grep", "share"}

// Commands that work in the folder they stand in where no word names one, with the words
// after their name that say what they do.
var urScriptFolderCommands = [][]string{{"go", "build"}, {"go", "run"}}

// Runs one command of ur with the streams of the script's call.
func (self *urScript) run(ctx context.Context, call *bash.Call, words []string) int {
	if 0 < len(words) && slices.Contains(urScriptLeftOut, words[0]) {
		return call.Fail("%s isn't for a script", words[0])
	}
	if len(words) == 0 {
		return call.Fail("which command? ur help lists them")
	}
	if words[0] == "git" || words[0] == "jj" {
		if status, ran := self.runGit(ctx, call, words); ran {
			return status
		}
	}
	args, shown := []string{"ur", words[0]}, []string{}
	for _, word := range words[1:] {
		outside, err := self.outside(ctx, call, words[0], word)
		if err != nil {
			return call.Fail("%s: %s", word, err)
		}
		args = append(args, outside)
		if at := strings.Index(outside, "ur://"); outside != word && 0 <= at {
			// the word up to the url is its option, the same in both
			shown = append(shown, strings.TrimSuffix(outside[at:], "/"), strings.TrimSuffix(word[at:], "/"))
		}
	}
	args = self.inFolder(ctx, call, args)
	if command := urCommands[words[0]]; command != nil && self.network != "" && strings.Contains(command.usage, "--network") &&
		!slices.ContainsFunc(words, func(word string) bool { return strings.HasPrefix(word, "--network") }) {
		args = slices.Insert(args, 2, "--network="+self.network)
	}
	inner := *self.cli
	inner.stdin, inner.stdout, inner.stderr = call.Stdin, call.Stdout, call.Stderr
	inner.stdinIsTerminal = func() bool { return false }
	inner.stdoutIsTerminal = func() bool { return false }
	if 0 < len(shown) {
		// what a command says of a path comes back under the name the script gave it
		named := &renamingWriter{writer: call.Stdout, replacer: strings.NewReplacer(shown...)}
		defer named.flush()
		inner.stdout = named
	}
	return inner.main(ctx, args)
}

// Puts a command that goes by its folder into the script's.
func (self *urScript) inFolder(ctx context.Context, call *bash.Call, args []string) []string {
	local, isLocal := self.localFolder(call.Dir)
	switch args[1] {
	case "git", "jj":
		if isLocal {
			// each takes its folder in its own way
			return slices.Insert(args, 2, map[string]string{"git": "-C", "jj": "-R"}[args[1]], local)
		}
	case "rg", "grep":
		// a search with no path is of the folder it stands in, and never of the process's own
		if len(sidecar.RgPaths(&sidecar.RgArgs{Args: args[2:], Grep: args[1] == "grep"})) == 0 {
			if folder, err := self.outside(ctx, call, args[1], call.Dir); err == nil {
				return append(args, folder)
			}
		}
	}
	for _, command := range urScriptFolderCommands {
		if isLocal && len(command)+1 <= len(args) && slices.Equal(args[1:len(command)+1], command) &&
			!slices.ContainsFunc(args[len(command)+1:], func(word string) bool { return !strings.HasPrefix(word, "-") }) {
			return append(args, local)
		}
	}
	return args
}

// A folder of the script's as the computer has it, for one in /tmp.
func (self *urScript) localFolder(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name+"/", "/tmp/")
	if !ok {
		return "", false
	}
	return filepath.Join(self.folder, filepath.FromSlash(strings.TrimSuffix(rest, "/"))), true
}

var errUrScriptFile = errors.New("this command takes a file of the computer; cp it to /tmp first")

// What a word of a command is outside of the script. One that names no file is itself.
func (self *urScript) outside(ctx context.Context, call *bash.Call, command string, word string) (string, error) {
	option, value := "", word
	if strings.HasPrefix(word, "-") {
		name, given, joined := strings.Cut(word, "=")
		if !joined {
			return word, nil
		}
		option, value = name+"=", given
	}
	if value == "" || strings.Contains(value, "://") || strings.ContainsAny(value, "\n") {
		return word, nil
	}
	name := call.Path(value)
	_, err := call.Files.Lstat(ctx, name)
	if local, ok := self.localFolder(name); ok && (err == nil || path.IsAbs(value)) {
		return option + local, nil
	}
	if inner, ok := strings.CutPrefix(name, "/evs/"); ok && (err == nil || path.IsAbs(value)) {
		first, rest, _ := strings.Cut(inner, "/")
		repo := self.evs.Named(ctx, first)
		if repo == nil || repo.Url == "" {
			return "", fs.ErrNotExist
		}
		if !slices.Contains(urScriptUrlCommands, command) {
			return "", errUrScriptFile
		}
		if rest == "" {
			return option + repo.Url, nil
		}
		return option + repo.Url + "/" + rest, nil
	}
	if filepath.IsAbs(value) || strings.HasPrefix(value, "~") || slices.Contains(strings.Split(filepath.ToSlash(value), "/"), "..") {
		// a name on the computer, which a script has no way to
		if _, err := os.Lstat(value); err == nil || strings.HasPrefix(value, "~") {
			return "", errors.New("No such file or directory")
		}
	}
	return word, nil
}

// Writes lines with some texts in them replaced.
type renamingWriter struct {
	writer   io.Writer
	replacer *strings.Replacer
	line     []byte
}

func (self *renamingWriter) Write(data []byte) (int, error) {
	self.line = append(self.line, data...)
	at := bytes.LastIndexByte(self.line, '\n')
	if at < 0 {
		return len(data), nil
	}
	whole := self.line[:at+1]
	_, err := self.replacer.WriteString(self.writer, string(whole))
	self.line = append([]byte{}, self.line[at+1:]...)
	return len(data), err
}

func (self *renamingWriter) flush() {
	_, _ = self.replacer.WriteString(self.writer, string(self.line))
	self.line = nil
}

// Asks on the controlling terminal, never on stdin.
func (self *urCli) confirmScriptChanges(ctx context.Context, count int) error {
	tty, err := self.openTty()
	if err != nil {
		return fmt.Errorf("this would replace or remove %d files, which a person has to allow in their own terminal", count)
	}
	defer tty.Close()
	if _, err := fmt.Fprintf(tty, "This script would replace or remove %d files of your network, and maybe more. Let it go on? [y/N] ", count); err != nil {
		return err
	}
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		return errors.New("stopped, since you said no to replacing or removing so many files")
	}
	return nil
}
