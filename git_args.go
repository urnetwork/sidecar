//go:build !ios_extension && !sidecar_http

// The bundled git's whitelist (DESIGN-COMPUTE §13.5's table, §13.6, D-GIT-3, Q-GIT-1; GIT-M13-07): the argv the git
// tool and ur git take, read before anything is opened, so a refused command writes nothing:
//
//	commands  §13.5's: init, clone, status, diff, add, rm, mv, commit, log, show, branch, switch, checkout, restore,
//	          reset, merge, fetch, pull, push, stash, tag, grep and worktree. Anything else, §13.5's unsupported row
//	          among it (rebase, which Q-GIT-1's answer keeps out at launch, QD-1304; cherry-pick, revert, bisect,
//	          blame, submodule, lfs, config), answers "not supported by ur git; supported: …" with the commands, so
//	          an agent changes approach instead of retrying
//	flags     each command's flags as §13.5 names them and the porcelain (GitRun) parses them; any other answers "not
//	          supported by ur git; supported: …" with the command's own forms, and is never passed on to a default.
//	          Boolean short flags may be bundled (-sb, -rf, -in), a short flag taking a value last among them (-am <m>)
//	          or its value joined to it (-U3, -n5), and a long one's value given after = (--format=%h); the argv
//	          GitRun gets has each flag apart
//	global    -C <dir> before the command, the worktree the command runs in, relative to where it runs and never
//	          leaving it; --no-pager and -P, which change nothing since nothing pages; every other global option is
//	          refused, -c and --config among them, so no command sets config (§13.7)
//	no-ops    --no-color on diff, log, show and grep, which change nothing since nothing is colored, and how much more clone
//	          and fetch say (--progress)
//	quiet     -q where stock git takes it: a command that ends well prints nothing (GitParsedArgs.Quiet)
//	passed    the flags of clone and fetch that only have less of the history come (--depth, --single-branch). It comes whole
//	          here, so the command goes on without them, and its answer says so (GitParsedArgs.Note)
//
// Package functions, safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"sync"
)

// The answers' fixed words.
const (
	gitUnsupportedPhrase = "not supported by ur git; supported: "
	// The name every unsupported command counts under that is no command's name (GitUnsupportedCounts).
	GitUnsupportedOtherName = "<other>"
)

// One flag a command takes: its spellings, and whether it takes a value.
type gitArgsFlag struct {
	names []string
	value bool
}

// One command's whitelist.
type gitArgsCommand struct {
	// The forms the command takes, which an unsupported flag's answer lists.
	usage []string
	flags []gitArgsFlag
	// Flags that change nothing here, dropped from the argv.
	noOps []string
	// Takes gitArgsQuiet: a command that ends well then prints nothing.
	quiet bool
	// Flags dropped as well, which the answer says the command went on without.
	passed []gitArgsFlag
	// Prefixes a flag's whole value rides on (log's --pretty=format:).
	prefixes []string
	// Takes -<count>, log's.
	count bool
	// Writes nothing: what the git tool's tier reads (R), with its subcommands that write none.
	reads bool
	// The first argument's names that make it read alone (stash list, branch with no name, tag with no name).
	readForms []string
}

var gitArgsQuiet = []string{"-q", "--quiet"}

// How much more or less clone and fetch say of what they do, which is the same here whatever is asked.
var gitArgsSaid = []string{"-v", "--verbose", "--progress", "--no-progress"}

// How much of the history clone and fetch bring.
var gitArgsHistory = []gitArgsFlag{
	{names: []string{"--depth", "--shallow-since", "--filter"}, value: true}, {names: []string{"--single-branch", "--no-tags"}},
}

// What does the job of some of §13.5's unsupported commands, which their answers add.
var gitArgsHints = map[string]string{
	"rebase":      "merge integrates another branch's work: fetch, then merge origin/<branch>",
	"cherry-pick": "merge integrates another branch's work",
	"config":      "ur git reads user.name and user.email from .git/config and sets nothing",
}

// The whitelist: see the file header.
var gitArgsCommands = map[string]*gitArgsCommand{
	"init": {usage: []string{"init [<folder>]"}, quiet: true},
	"clone": {
		usage: []string{"clone <repository> [<folder>] [--branch <branch>] [--sparse <prefix>]"},
		flags: []gitArgsFlag{{names: []string{"--branch", "-b"}, value: true}, {names: []string{"--sparse"}, value: true}},
		noOps: gitArgsSaid, passed: gitArgsHistory, quiet: true,
	},
	"status": {
		usage: []string{"status [-s | --short] [-b | --branch] [--porcelain[=v1]] [--long]"},
		flags: []gitArgsFlag{
			{names: []string{"-s", "--short"}}, {names: []string{"-b", "--branch"}}, {names: []string{"--porcelain", "--porcelain=v1"}},
			{names: []string{"--long"}},
		},
		reads: true,
	},
	"diff": {
		usage: []string{"diff [--staged | --cached] [--stat | --name-only | --name-status] [-U<n>] [<rev> [<rev>] | <rev>..<rev>] [-- <path>...]"},
		flags: []gitArgsFlag{
			{names: []string{"--staged", "--cached"}}, {names: []string{"--stat"}}, {names: []string{"--name-only"}},
			{names: []string{"--name-status"}}, {names: []string{"--no-renames"}}, {names: []string{"-U", "--unified"}, value: true},
		},
		noOps: []string{"--no-color"},
		reads: true,
	},
	"add": {
		usage: []string{"add [-A | -u] [--] <path>..."},
		flags: []gitArgsFlag{{names: []string{"-A", "--all"}}, {names: []string{"-u", "--update"}}},
	},
	"rm": {
		usage: []string{"rm [--cached] [-r] [-f] [--] <path>..."},
		flags: []gitArgsFlag{{names: []string{"--cached"}}, {names: []string{"-r"}}, {names: []string{"-f", "--force"}}},
		quiet: true,
	},
	"mv": {usage: []string{"mv <source>... <destination>"}},
	"commit": {
		usage: []string{"commit -m <message>... [-a] [--amend] [--allow-empty]"},
		flags: []gitArgsFlag{
			{names: []string{"-m", "--message"}, value: true}, {names: []string{"-a", "--all"}}, {names: []string{"--amend"}},
			{names: []string{"--allow-empty"}},
		},
		quiet: true,
	},
	"log": {
		usage: []string{"log [-n <count> | -<count>] [--oneline] [--stat] [--format=<format>] [<rev>] [-- <path>...]"},
		flags: []gitArgsFlag{
			{names: []string{"-n", "--max-count"}, value: true}, {names: []string{"--oneline"}}, {names: []string{"--stat"}},
			{names: []string{"--format"}, value: true},
		},
		prefixes: []string{"--pretty=format:", "--pretty=tformat:"},
		noOps:    []string{"--no-color"},
		count:    true,
		reads:    true,
	},
	"show": {usage: []string{"show [<commit> | <rev>:<path>]..."}, noOps: []string{"--no-color"}, reads: true},
	"branch": {
		usage:     []string{"branch [--list]", "branch <name> [<start>]", "branch (-d | -D) <name>..."},
		flags:     []gitArgsFlag{{names: []string{"-d", "--delete"}}, {names: []string{"-D"}}, {names: []string{"--list"}}},
		readForms: []string{"", "--list"},
	},
	"switch":   {usage: []string{"switch [-c] <branch> [<start>]"}, flags: []gitArgsFlag{{names: []string{"-c", "--create"}}}, quiet: true},
	"checkout": {usage: []string{"checkout [-b] <branch> [<start>]", "checkout -- <path>..."}, flags: []gitArgsFlag{{names: []string{"-b"}}}, quiet: true},
	"restore": {
		usage: []string{"restore [--staged] [--] <path>..."},
		flags: []gitArgsFlag{{names: []string{"--staged", "-S"}}, {names: []string{"--worktree", "-W"}}},
	},
	"reset": {
		usage: []string{"reset [--soft | --mixed | --hard] [<commit>]"},
		flags: []gitArgsFlag{{names: []string{"--soft"}}, {names: []string{"--mixed"}}, {names: []string{"--hard"}}},
		quiet: true,
	},
	"merge": {usage: []string{"merge [<commit>]", "merge --abort"}, flags: []gitArgsFlag{{names: []string{"--abort"}}}, quiet: true},
	"fetch": {usage: []string{"fetch [origin] [<branch>...]"}, noOps: gitArgsSaid, passed: gitArgsHistory, quiet: true},
	"pull":  {usage: []string{"pull [origin] [<branch>]"}, quiet: true},
	"push": {usage: []string{"push [-u] [origin] [<branch>[:<remote branch>]]", "push [--force] [--delete] [origin] <branch or tag>... (outside hosts)"},
		flags: []gitArgsFlag{{names: []string{"-u", "--set-upstream"}}, {names: []string{"-f", "--force"}}, {names: []string{"-d", "--delete"}}}, quiet: true},
	"stash": {usage: []string{"stash [push]", "stash pop", "stash list", "stash drop"}, readForms: []string{"list"}},
	"tag": {
		usage:     []string{"tag [-l]", "tag <name> [<commit>]", "tag -a <name> -m <message> [<commit>]"},
		flags:     []gitArgsFlag{{names: []string{"-a", "--annotate"}}, {names: []string{"-m", "--message"}, value: true}, {names: []string{"-l", "--list"}}},
		readForms: []string{"", "-l", "--list"},
	},
	"grep": {
		usage: []string{"grep [-n] [-i] [-l] [-F] [-e <pattern> | <pattern>] [-- <path>...]"},
		flags: []gitArgsFlag{
			{names: []string{"-n", "--line-number"}}, {names: []string{"-i", "--ignore-case"}},
			{names: []string{"-l", "--files-with-matches", "--name-only"}}, {names: []string{"-F", "--fixed-strings"}},
			{names: []string{"-E", "--extended-regexp"}}, {names: []string{"-e"}, value: true},
		},
		noOps: []string{"--no-color"},
		reads: true,
	},
	"worktree": {
		usage: []string{"worktree add [-b <branch> | --detach] <path> [<commit>]", "worktree list [--porcelain]", "worktree remove [--force] <path>"},
		flags: []gitArgsFlag{
			{names: []string{"-b"}, value: true}, {names: []string{"--detach"}}, {names: []string{"--porcelain"}}, {names: []string{"-f", "--force"}},
		},
		readForms: []string{"list"},
	},
}

// The supported commands, sorted, as the answers list them.
func gitArgsCommandNames() []string {
	names := make([]string, 0, len(gitArgsCommands))
	for name := range gitArgsCommands {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// A command, a flag or a global option the whitelist does not take: see the file header.
type GitUnsupportedError struct {
	// The command as named; "" for a global option before any command.
	Command string
	// The flag or option refused; "" for an unsupported command.
	Flag string
	// What is supported in its place: the commands, the command's forms, or the global options.
	Supported []string
	// What does the job instead, "" for nothing to say.
	Hint string
	// The tool that answers: "" for git, "jj" for ur jj (jj_args.go).
	tool string
}

// The answer, one line, and the hint on its own.
func (self *GitUnsupportedError) Error() string {
	tool, phrase := "git", gitUnsupportedPhrase
	if self.tool != "" {
		tool, phrase = self.tool, "not supported by ur "+self.tool+"; supported: "
	}
	what := ""
	switch {
	case self.Command == "" && self.Flag == "":
		what = tool + ": a command is needed, which is "
	case self.Command == "":
		what = fmt.Sprintf("%s: '%s' is ", tool, self.Flag)
	case self.Flag == "":
		what = fmt.Sprintf("%s: '%s' is ", tool, self.Command)
	default:
		what = fmt.Sprintf("%s %s: '%s' is ", tool, self.Command, self.Flag)
	}
	text := what + phrase + strings.Join(self.Supported, "; ")
	if self.Hint != "" {
		text += "\nhint: " + self.Hint
	}
	return text
}

// The exit status the answer carries: git's for a command it does not know (1), its parse-options' for a flag (129),
// jj's for either (2).
func (self *GitUnsupportedError) ExitCode() int {
	if self.tool != "" {
		return 2
	}
	if self.Flag == "" {
		return 1
	}
	return 129
}

// What gitParseArgs read.
type GitParsedArgs struct {
	// The worktree directory -C named, relative to where the command runs and never leaving it; "" for none.
	Dir string
	// The command.
	Command string
	// The argv GitRun runs: the command, then each flag apart, values after them, no-ops dropped.
	Args []string
	// Whether the command writes nothing.
	Reads bool
	// The flags that the command goes on without (gitArgsCommand.passed), each once.
	Passed []string
	// Whether the command prints nothing where it ends well (gitArgsCommand.quiet).
	Quiet bool
	// The argv is ur jj's, which GitRun reads itself.
	jj bool
}

// The line of the answer on what the command went on without, "" for nothing.
func (self *GitParsedArgs) Note() string {
	if len(self.Passed) == 0 {
		return ""
	}
	return "git " + self.Command + ": went on without " + harnessReadbackNames(self.Passed) + ": the whole history comes\n"
}

// Reads argv as the front end a call takes: git's, or ur jj's (jj_args.go).
func gitParseFront(jj bool, argv []string) (*GitParsedArgs, error) {
	if !jj {
		return gitParseArgs(argv)
	}
	parsed, err := jjParseArgs(argv)
	if err != nil {
		return nil, err
	}
	return &GitParsedArgs{Dir: parsed.Dir, Command: parsed.Command, Args: argv, Reads: parsed.Reads, jj: true}, nil
}

// Reads argv after `git`: see the file header. A refusal is a *GitUnsupportedError.
func gitParseArgs(argv []string) (*GitParsedArgs, error) {
	parsed := &GitParsedArgs{}
	globals := []string{"-C <dir>", "--no-pager"}
	at := 0
	for at < len(argv) && strings.HasPrefix(argv[at], "-") {
		option := argv[at]
		switch {
		case option == "--no-pager" || option == "-P":
			at += 1
		case option == "-C" || strings.HasPrefix(option, "-C"):
			dir := strings.TrimPrefix(option, "-C")
			if dir == "" {
				if len(argv) <= at+1 {
					return nil, &GitUnsupportedError{Flag: option, Supported: globals, Hint: "-C takes a directory"}
				}
				dir = argv[at+1]
				at += 1
			}
			at += 1
			cleaned := path.Clean(strings.ReplaceAll(dir, "\\", "/"))
			if path.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
				return nil, &GitUnsupportedError{Flag: "-C " + dir, Supported: globals, Hint: "-C names a directory inside the one the command runs in"}
			}
			if cleaned == "." {
				cleaned = ""
			}
			parsed.Dir = path.Join(parsed.Dir, cleaned)
		case option == "-c" || option == "--config" || strings.HasPrefix(option, "--config=") || strings.HasPrefix(option, "--config-env"):
			return nil, &GitUnsupportedError{Flag: option, Supported: globals, Hint: "no command of ur git sets config"}
		default:
			flag, _, _ := strings.Cut(option, "=")
			return nil, &GitUnsupportedError{Flag: flag, Supported: globals}
		}
	}
	if len(argv) <= at {
		return nil, &GitUnsupportedError{Supported: gitArgsCommandNames()}
	}
	parsed.Command = argv[at]
	command := gitArgsCommands[parsed.Command]
	if command == nil {
		return nil, &GitUnsupportedError{Command: parsed.Command, Supported: gitArgsCommandNames(), Hint: gitArgsHints[parsed.Command]}
	}
	refuse := func(flag string) error {
		return &GitUnsupportedError{Command: parsed.Command, Flag: flag, Supported: command.usage}
	}
	among := func(flags []gitArgsFlag, name string) *gitArgsFlag {
		for at := range flags {
			if slices.Contains(flags[at].names, name) {
				return &flags[at]
			}
		}
		return nil
	}
	find := func(name string) *gitArgsFlag { return among(command.flags, name) }
	parsed.Args = []string{parsed.Command}
	rest := argv[at+1:]
	paths := false
	first := ""
	for index := 0; index < len(rest); index += 1 {
		arg := rest[index]
		if index == 0 {
			first = arg
		}
		switch {
		case paths || arg == "-" || !strings.HasPrefix(arg, "-"):
			parsed.Args = append(parsed.Args, arg)
			continue
		case arg == "--":
			paths = true
			parsed.Args = append(parsed.Args, arg)
			continue
		case slices.Contains(command.noOps, arg):
			if index == 0 {
				first = ""
			}
			continue
		case command.quiet && slices.Contains(gitArgsQuiet, arg):
			parsed.Quiet = true
			continue
		case command.count && strings.Trim(arg[1:], "0123456789") == "" && 1 < len(arg):
			parsed.Args = append(parsed.Args, arg)
			continue
		}
		if name, _, valued := strings.Cut(arg, "="); among(command.passed, name) != nil && find(arg) == nil {
			flag := among(command.passed, name)
			switch {
			case valued && !flag.value, flag.value && !valued && len(rest) <= index+1:
				return nil, refuse(name)
			case flag.value && !valued:
				index += 1
			}
			if !slices.Contains(parsed.Passed, name) {
				parsed.Passed = append(parsed.Passed, name)
			}
			continue
		}
		if slices.ContainsFunc(command.prefixes, func(prefix string) bool { return strings.HasPrefix(arg, prefix) }) {
			parsed.Args = append(parsed.Args, arg)
			continue
		}
		if strings.HasPrefix(arg, "--") {
			if find(arg) != nil && strings.Contains(arg, "=") {
				// a spelling that holds its own = (--porcelain=v1)
				parsed.Args = append(parsed.Args, arg)
				continue
			}
			name, value, valued := strings.Cut(arg, "=")
			flag := find(name)
			switch {
			case flag == nil, valued && !flag.value:
				return nil, refuse(name)
			case flag.value && valued:
				parsed.Args = append(parsed.Args, name, value)
			case flag.value:
				if len(rest) <= index+1 {
					return nil, refuse(name)
				}
				parsed.Args = append(parsed.Args, name, rest[index+1])
				index += 1
			default:
				parsed.Args = append(parsed.Args, name)
			}
			continue
		}
		// short flags, bundled: each a boolean one, else one taking a value, which takes the rest or the next argument
		letters := arg[1:]
		for position := 0; position < len(letters); position += 1 {
			name := "-" + letters[position:position+1]
			if command.quiet && slices.Contains(gitArgsQuiet, name) {
				parsed.Quiet = true
				continue
			}
			flag := find(name)
			if flag == nil {
				return nil, refuse(name)
			}
			if !flag.value {
				parsed.Args = append(parsed.Args, name)
				continue
			}
			if value := letters[position+1:]; value != "" {
				parsed.Args = append(parsed.Args, name, value)
			} else if index+1 < len(rest) {
				parsed.Args = append(parsed.Args, name, rest[index+1])
				index += 1
			} else {
				return nil, refuse(name)
			}
			break
		}
	}
	parsed.Reads = command.reads || slices.Contains(command.readForms, first)
	if parsed.Command == "branch" || parsed.Command == "tag" {
		// a name given makes a branch or a tag, or a flag deletes one: list alone reads
		parsed.Reads = len(rest) == 0 || (len(rest) == 1 && slices.Contains(command.readForms, rest[0]))
	}
	return parsed, nil
}

// The name an unsupported command counts under: its own where it reads as a command's name within settings' bound,
// else GitUnsupportedOtherName, so no argument, path or text an agent typed is ever counted.
func gitUnsupportedName(command string, settings *GitSettings) string {
	if command == "" || settings.UnsupportedNameByteCount < len(command) {
		return GitUnsupportedOtherName
	}
	for at, c := range []byte(command) {
		lower, digit := 'a' <= c && c <= 'z', '0' <= c && c <= '9'
		if !(lower || (0 < at && (digit || c == '-'))) {
			return GitUnsupportedOtherName
		}
	}
	return command
}

// The unsupported counts' place in a network's sealed local state: their own directory and class, and their file.
const (
	gitCountsDirectory   = "git"
	gitCountsName        = "unsupported"
	gitCountsFileVersion = 1
)

// Orders every count's read and write in this process, whichever store it is kept in: the file is small and written
// rarely, and one lock keeps two calls from losing each other's count.
var gitUnsupportedCountsLock sync.Mutex

// One unsupported command's count.
type GitUnsupportedCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// The counts' file.
type gitCountsFile struct {
	Version int              `json:"version"`
	Counts  map[string]int64 `json:"counts"`
}

// The unsupported commands' counts (§13.12's telemetry, §13.6; GIT-M13-07): each by its name alone, never an argument
// (gitUnsupportedName), in a small file of the network's sealed local state that `ur status` shows and nothing sends
// anywhere, since no route for sending them is designed. At most UnsupportedNameCount names; a name past them is not
// counted. Safe for concurrent use.
type GitUnsupportedCounts struct {
	store    SidecarStore
	settings *GitSettings
}

// The counts kept in store, a network's sealed local state (Sidecar.LocalStore).
func NewGitUnsupportedCounts(store SidecarStore, settings *GitSettings) (*GitUnsupportedCounts, error) {
	if settings == nil {
		settings = DefaultGitSettings()
	}
	directory, err := store.Directory(gitCountsDirectory, gitCountsDirectory)
	if err != nil {
		return nil, err
	}
	return &GitUnsupportedCounts{store: directory, settings: settings}, nil
}

// The file's counts, none where it stands not.
func (self *GitUnsupportedCounts) readWithLock() (map[string]int64, error) {
	reader, err := self.store.Open(gitCountsName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return map[string]int64{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, self.settings.StateFileByteCount+1))
	if err != nil {
		return nil, err
	}
	if self.settings.StateFileByteCount < int64(len(content)) {
		return nil, fmt.Errorf("%w: the unsupported counts are past %d bytes", ErrGitFileTooLarge, self.settings.StateFileByteCount)
	}
	file := &gitCountsFile{}
	if err := json.Unmarshal(content, file); err != nil || file.Version != gitCountsFileVersion {
		return nil, fmt.Errorf("%w: the unsupported counts do not read", ErrSidecarStoreFailed)
	}
	if file.Counts == nil {
		file.Counts = map[string]int64{}
	}
	return file.Counts, nil
}

// Counts one unsupported command, by gitUnsupportedName's name for it.
func (self *GitUnsupportedCounts) Count(command string) error {
	name := gitUnsupportedName(command, self.settings)
	gitUnsupportedCountsLock.Lock()
	defer gitUnsupportedCountsLock.Unlock()
	counts, err := self.readWithLock()
	if err != nil {
		return err
	}
	if _, held := counts[name]; !held && self.settings.UnsupportedNameCount <= len(counts) {
		return nil
	}
	counts[name] += 1
	encoded, err := json.Marshal(&gitCountsFile{Version: gitCountsFileVersion, Counts: counts})
	if err != nil {
		return err
	}
	writer, err := self.store.Create(gitCountsName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// Every count, the most counted first, then by name.
func (self *GitUnsupportedCounts) Read() ([]*GitUnsupportedCount, error) {
	gitUnsupportedCountsLock.Lock()
	counts, err := self.readWithLock()
	gitUnsupportedCountsLock.Unlock()
	if err != nil {
		return nil, err
	}
	out := []*GitUnsupportedCount{}
	for name, count := range counts {
		out = append(out, &GitUnsupportedCount{Name: name, Count: count})
	}
	slices.SortFunc(out, func(a *GitUnsupportedCount, b *GitUnsupportedCount) int {
		if a.Count != b.Count {
			if b.Count < a.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// The git tool's arguments that do not read as argv.
var errGitToolArgs = errors.New("the git tool takes args, an array of strings: git's argv after git")

// The git tool's arguments as argv.
func gitToolArgv(args []byte) ([]string, error) {
	in := &struct {
		Args []string `json:"args"`
	}{}
	decoder := json.NewDecoder(strings.NewReader(string(args)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(in); err != nil {
		return nil, harnessArgumentsRefused(errGitToolArgs, err, in)
	}
	if in.Args == nil {
		return nil, errGitToolArgs
	}
	return in.Args, nil
}
