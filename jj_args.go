//go:build !ios_extension && !sidecar_http

// ur jj's whitelist (DESIGN-THIRD-PASS.md 52.4's table), read before anything is opened, so a refused command writes
// nothing, as the bundled git's is (git_args.go):
//
//	commands  52.4's, by their own names and stock jj's short ones (st, desc, ci, b, op). Anything else answers "not
//	          supported by ur jj; supported: …" with the commands, one that opens an editor or a diff tool (split,
//	          resolve, diffedit) among them
//	flags     each command's as listed, in any place before `--`; any other answers the same with the command's forms.
//	          A value follows its flag, joined to a short one, or after =
//	global    -R <dir>, or git's -C, the worktree the command runs in, relative to where it runs and never leaving it;
//	          --ignore-working-copy, which leaves the files out; --no-pager, --color and --quiet, which change nothing
//
// Package functions, safe for concurrent use.

package sidecar

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Each command by its full name: the first form is the one an unsupported flag's answer opens with.
var jjArgsCommands = map[string]*gitArgsCommand{
	"status": {usage: []string{"status [<path>...]"}, reads: true},
	"diff": {
		usage: []string{"diff [-r <revset> | --from <rev> --to <rev>] [-s | --stat | --name-only] [--context <n>] [<path>...]"},
		flags: slices.Concat([]gitArgsFlag{{names: []string{"-r", "--revisions"}, value: true}, {names: []string{"-f", "--from"}, value: true}, {names: []string{"-t", "--to"}, value: true}}, jjArgsDiffFlags),
		noOps: []string{"--git"}, reads: true,
	},
	"show": {
		usage: []string{"show [<rev>] [-s | --stat | --name-only] [--context <n>]"},
		flags: slices.Concat([]gitArgsFlag{{names: []string{"-r"}, value: true}}, jjArgsDiffFlags),
		noOps: []string{"--git"}, reads: true,
	},
	"log": {
		usage: []string{"log [-r <revset>] [-n <count>] [--reversed] [-G | --no-graph] [-p | -s | --stat | --name-only] [<path>...]"},
		flags: slices.Concat([]gitArgsFlag{{names: []string{"-r", "--revisions"}, value: true}, {names: []string{"--reversed"}}}, jjArgsLogFlags, jjArgsDiffFlags),
		noOps: []string{"--git"}, reads: true,
	},
	"evolog": {
		usage: []string{"evolog [-r <rev>] [-n <count>] [-G | --no-graph] [-p | -s | --stat | --name-only]"},
		flags: slices.Concat([]gitArgsFlag{{names: []string{"-r", "--revisions", "--revision"}, value: true}}, jjArgsLogFlags, jjArgsDiffFlags),
		noOps: []string{"--git"}, reads: true,
	},
	"file list": {usage: []string{"file list [-r <rev>] [<path>...]"}, flags: []gitArgsFlag{{names: []string{"-r", "--revision"}, value: true}}, reads: true},
	"file show": {usage: []string{"file show [-r <rev>] <path>..."}, flags: []gitArgsFlag{{names: []string{"-r", "--revision"}, value: true}}, reads: true},
	"describe":  {usage: []string{"describe [<rev>...] -m <message>"}, flags: []gitArgsFlag{{names: []string{"-r"}, value: true}, jjArgsMessage}},
	"new": {
		usage: []string{"new [<rev>...] [-m <message>] [-A <rev> | -B <rev>] [--no-edit]"},
		flags: []gitArgsFlag{
			{names: []string{"-r", "-o", "--onto", "-d"}, value: true}, jjArgsMessage, {names: []string{"--no-edit"}},
			{names: []string{"-A", "--insert-after", "--after"}, value: true}, {names: []string{"-B", "--insert-before", "--before"}, value: true},
		},
	},
	"commit": {usage: []string{"commit -m <message> [<path>...]"}, flags: []gitArgsFlag{jjArgsMessage}},
	"edit":   {usage: []string{"edit <rev>"}, flags: []gitArgsFlag{{names: []string{"-r"}, value: true}}},
	"squash": {
		usage: []string{"squash [-r <rev> | --from <revset> --into <rev>] [-m <message> | -u] [-k] [<path>...]"},
		flags: []gitArgsFlag{
			{names: []string{"-r", "--revision"}, value: true}, {names: []string{"-f", "--from"}, value: true}, {names: []string{"-t", "--into", "--to"}, value: true},
			jjArgsMessage, {names: []string{"-u", "--use-destination-message"}}, {names: []string{"-k", "--keep-emptied"}},
		},
	},
	"abandon": {usage: []string{"abandon [<revset>...] [--retain-bookmarks]"}, flags: []gitArgsFlag{{names: []string{"-r"}, value: true}, {names: []string{"--retain-bookmarks"}}}},
	"restore": {
		usage: []string{"restore [--from <rev>] [--into <rev>] [-c <rev>] [<path>...]"},
		flags: []gitArgsFlag{{names: []string{"-f", "--from"}, value: true}, {names: []string{"-t", "--into", "--to"}, value: true}, {names: []string{"-c", "--changes-in"}, value: true}},
	},
	"rebase": {
		usage: []string{"rebase [-r <revset> | -s <revset> | -b <revset>] -d <rev>... [--skip-emptied]"},
		flags: []gitArgsFlag{
			{names: []string{"-r", "--revisions"}, value: true}, {names: []string{"-s", "--source"}, value: true}, {names: []string{"-b", "--branch"}, value: true},
			{names: []string{"-d", "--destination", "-o", "--onto"}, value: true}, {names: []string{"--skip-emptied"}},
		},
	},
	"undo":              {usage: []string{"undo"}},
	"operation log":     {usage: []string{"op log [-n <count>]"}, flags: []gitArgsFlag{jjArgsLimit, jjArgsNoGraph}, reads: true},
	"operation restore": {usage: []string{"op restore <operation>"}},
	"bookmark list": {
		usage: []string{"bookmark list [-a] [-t] [-r <revset>] [<name>...]"},
		flags: []gitArgsFlag{{names: []string{"-a", "--all-remotes"}}, {names: []string{"-t", "--tracked"}}, {names: []string{"-r", "--revisions"}, value: true}}, reads: true,
	},
	"bookmark create": {usage: []string{"bookmark create [-r <rev>] <name>..."}, flags: []gitArgsFlag{jjArgsBookmarkTo}},
	"bookmark set":    {usage: []string{"bookmark set [-r <rev>] [-B] <name>..."}, flags: []gitArgsFlag{jjArgsBookmarkTo, jjArgsBackwards}},
	"bookmark move": {
		usage: []string{"bookmark move [--from <revset>] [--to <rev>] [-B] [<name>...]"},
		flags: []gitArgsFlag{{names: []string{"-f", "--from"}, value: true}, {names: []string{"-t", "--to"}, value: true}, jjArgsBackwards},
	},
	"bookmark delete":  {usage: []string{"bookmark delete <name>..."}},
	"bookmark forget":  {usage: []string{"bookmark forget <name>..."}},
	"bookmark rename":  {usage: []string{"bookmark rename <old name> <new name>"}},
	"bookmark track":   {usage: []string{"bookmark track <name>..."}, flags: []gitArgsFlag{jjArgsRemote}},
	"bookmark untrack": {usage: []string{"bookmark untrack <name>..."}, flags: []gitArgsFlag{jjArgsRemote}},
	"git fetch":        {usage: []string{"git fetch [-b <bookmark>]..."}, flags: []gitArgsFlag{{names: []string{"-b", "--branch", "--bookmark"}, value: true}, jjArgsRemote}},
	"git push": {
		usage: []string{"git push [-b <bookmark>]... [-c <revset>] [-r <revset>] [--tracked | --all] [--dry-run]"},
		flags: []gitArgsFlag{
			{names: []string{"-b", "--bookmark"}, value: true}, {names: []string{"-c", "--change"}, value: true}, {names: []string{"-r", "--revisions"}, value: true},
			{names: []string{"--tracked"}}, {names: []string{"--all"}}, {names: []string{"--dry-run"}}, jjArgsRemote,
		},
		noOps: []string{"-N", "--allow-new"},
	},
	"workspace add": {
		usage: []string{"workspace add [--name <name>] [-r <rev>] [-m <message>] <dir>"},
		flags: []gitArgsFlag{{names: []string{"--name"}, value: true}, {names: []string{"-r", "--revision"}, value: true}, jjArgsMessage},
	},
	"workspace list":   {usage: []string{"workspace list"}, reads: true},
	"workspace forget": {usage: []string{"workspace forget [<name>...]"}},
}

// Flags several commands share.
var (
	jjArgsMessage    = gitArgsFlag{names: []string{"-m", "--message"}, value: true}
	jjArgsLimit      = gitArgsFlag{names: []string{"-n", "--limit"}, value: true}
	jjArgsNoGraph    = gitArgsFlag{names: []string{"-G", "--no-graph"}}
	jjArgsBookmarkTo = gitArgsFlag{names: []string{"-r", "--revision", "-t", "--to"}, value: true}
	jjArgsBackwards  = gitArgsFlag{names: []string{"-B", "--allow-backwards"}}
	jjArgsRemote     = gitArgsFlag{names: []string{"--remote"}, value: true}
	jjArgsDiffFlags  = []gitArgsFlag{{names: []string{"-s", "--summary"}}, {names: []string{"--stat"}}, {names: []string{"--name-only"}}, {names: []string{"--context"}, value: true}}
	jjArgsLogFlags   = []gitArgsFlag{jjArgsLimit, jjArgsNoGraph, {names: []string{"-p", "--patch"}}}
)

// The names stock jj also gives a command or a group of them.
var jjArgsAliases = map[string]string{
	"st": "status", "desc": "describe", "ci": "commit", "op": "operation", "b": "bookmark", "evolution-log": "evolog", "obslog": "evolog",
	"bookmark b": "bookmark", "bookmark l": "bookmark list", "bookmark c": "bookmark create", "bookmark s": "bookmark set", "bookmark m": "bookmark move",
	"bookmark d": "bookmark delete", "bookmark f": "bookmark forget", "bookmark r": "bookmark rename", "bookmark t": "bookmark track",
}

// The commands that come in a group, one word before their own.
var jjArgsGroups = []string{"file", "operation", "bookmark", "git", "workspace"}

// What does the job of a command ur jj has not.
var jjArgsHints = map[string]string{
	"split":    "commit <path>... -m <message> puts some paths' changes in a change of their own",
	"resolve":  "edit the files in conflict and take their markers out; the next command sees it",
	"init":     "ur jj works in any folder git does, with nothing to set up",
	"redo":     "op log lists the operations; op restore <operation> goes back to one",
	"absorb":   "squash --into <rev> <path>... moves some paths' changes into an older one",
	"config":   "ur jj reads user.name and user.email from .git/config and sets nothing",
	"checkout": "new <rev> starts a change on one; edit <rev> changes one itself",
}

// The supported commands, sorted, as the answers list them.
func jjArgsCommandNames() []string {
	names := make([]string, 0, len(jjArgsCommands))
	for name := range jjArgsCommands {
		names = append(names, strings.Replace(name, "operation ", "op ", 1))
	}
	slices.Sort(names)
	return names
}

// What jjParseArgs read.
type JjParsedArgs struct {
	// The worktree directory -R named, relative to where the command runs and never leaving it; "" for none.
	Dir string
	// The command by its full name ("bookmark set"), and whether it changes no commit but @'s own.
	Command string
	Reads   bool
	// Leaves the worktree's files alone: neither read nor written.
	ignoreFiles bool
	// Each flag by its first name, its values in order, "" for a flag that takes none.
	flags    map[string][]string
	operands []string
}

// Whether flag was given.
func (self *JjParsedArgs) has(flag string) bool {
	return 0 < len(self.flags[flag])
}

// flag's last value, "" for none.
func (self *JjParsedArgs) value(flag string) string {
	if values := self.flags[flag]; 0 < len(values) {
		return values[len(values)-1]
	}
	return ""
}

// Reads argv after `jj`: see the file header. A refusal is a *GitUnsupportedError.
func jjParseArgs(argv []string) (*JjParsedArgs, error) {
	parsed := &JjParsedArgs{flags: map[string][]string{}}
	globals := []string{"-R <dir>", "--ignore-working-copy", "--no-pager"}
	var command *gitArgsCommand
	refuse := func(flag string, hint string) error {
		supported := globals
		if command != nil {
			supported = command.usage
		}
		return &GitUnsupportedError{tool: "jj", Command: parsed.Command, Flag: flag, Supported: supported, Hint: hint}
	}
	words := func(name string) error {
		if alias, ok := jjArgsAliases[name]; ok {
			name = alias
		}
		if slices.Contains(jjArgsGroups, name) {
			parsed.Command = name
			return nil
		}
		if command = jjArgsCommands[name]; command == nil {
			return &GitUnsupportedError{tool: "jj", Command: name, Supported: jjArgsCommandNames(), Hint: jjArgsHints[name]}
		}
		parsed.Command, parsed.Reads = name, command.reads
		return nil
	}
	for at := 0; at < len(argv); at += 1 {
		arg := argv[at]
		if arg == "--" && command != nil {
			parsed.operands = append(parsed.operands, argv[at+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			switch {
			case command != nil:
				parsed.operands = append(parsed.operands, arg)
			case parsed.Command != "":
				if err := words(parsed.Command + " " + arg); err != nil {
					return nil, err
				}
			default:
				if err := words(arg); err != nil {
					return nil, err
				}
			}
			continue
		}
		// a long flag, or short ones bundled, the last of which may take the rest as its value
		names, value, valued := []string{}, "", false
		if strings.HasPrefix(arg, "--") {
			name := ""
			name, value, valued = strings.Cut(arg, "=")
			names = append(names, name)
		} else {
			for letters := arg[1:]; letters != ""; {
				name := "-" + letters[:1]
				letters = letters[1:]
				names = append(names, name)
				if name == "-R" || name == "-C" || command != nil && jjArgsFlag(command, name) != nil && jjArgsFlag(command, name).value {
					value, valued = strings.TrimPrefix(letters, "="), letters != ""
					break
				}
			}
		}
		next := func(name string) (string, error) {
			if !valued {
				if len(argv) <= at+1 {
					return "", refuse(name, name+" takes a value")
				}
				at += 1
				value = argv[at]
			}
			valued = false
			return value, nil
		}
		for _, name := range names {
			switch name {
			case "-R", "-C", "--repository":
				given, err := next(name)
				if err != nil {
					return nil, err
				}
				dir := path.Clean(strings.ReplaceAll(given, "\\", "/"))
				if path.IsAbs(dir) || dir == ".." || strings.HasPrefix(dir, "../") {
					return nil, refuse(name+" "+given, name+" names a directory inside the one the command runs in")
				}
				if parsed.Dir = path.Join(parsed.Dir, dir); parsed.Dir == "." {
					parsed.Dir = ""
				}
				continue
			case "--ignore-working-copy":
				parsed.ignoreFiles = true
				continue
			case "--no-pager", "--quiet":
				continue
			case "--color":
				if _, err := next(name); err != nil {
					return nil, err
				}
				continue
			case "--config", "--config-file", "--config-toml":
				return nil, refuse(name, "no command of ur jj sets config")
			case "-i", "--interactive", "--tool":
				return nil, refuse(name, "nobody answers an editor or a diff tool here; name paths instead")
			case "-T", "--template":
				return nil, refuse(name, "ur jj prints one form, without templates")
			}
			if command == nil {
				return nil, refuse(name, "")
			}
			if slices.Contains(command.noOps, name) {
				continue
			}
			flag := jjArgsFlag(command, name)
			switch {
			case flag == nil, valued && !flag.value:
				return nil, refuse(name, "")
			case flag.value:
				given, err := next(name)
				if err != nil {
					return nil, err
				}
				parsed.flags[flag.names[0]] = append(parsed.flags[flag.names[0]], given)
			default:
				parsed.flags[flag.names[0]] = append(parsed.flags[flag.names[0]], "")
			}
		}
	}
	if command == nil {
		supported := jjArgsCommandNames()
		if parsed.Command != "" {
			prefix := strings.Replace(parsed.Command, "operation", "op", 1) + " "
			supported = slices.DeleteFunc(supported, func(name string) bool { return !strings.HasPrefix(name, prefix) })
		}
		return nil, &GitUnsupportedError{tool: "jj", Command: parsed.Command, Supported: supported}
	}
	return parsed, nil
}

// command's flag called name, nil for none.
func jjArgsFlag(command *gitArgsCommand, name string) *gitArgsFlag {
	for i := range command.flags {
		if slices.Contains(command.flags[i].names, name) {
			return &command.flags[i]
		}
	}
	return nil
}

// Stock jj's file patterns, none of which is taken.
var jjArgsPathPatterns = regexp.MustCompile(`^(~|all\(\)|none\(\)|((root|cwd|prefix|root-prefix|cwd-prefix)-)?(glob|file|root|cwd)(-i)?:)`)

// The path an operand names, "" for the whole worktree.
func jjCleanPath(operand string) (string, error) {
	if jjArgsPathPatterns.MatchString(operand) {
		return "", &GitUnsupportedError{tool: "jj", Flag: operand, Supported: []string{"<file or folder>, from the worktree's root"}}
	}
	return gitCleanPathspec(operand)
}
