package bash

import (
	"slices"
	"strings"
)

// Commands of one kind, for a list that a person reads.
type CommandGroup struct {
	Name  string
	Names []string
}

// Kinds of commands. What is new and stands in none of them is among the rest, so that a list always has it.
var commandKinds = []CommandGroup{
	{Name: "files", Names: []string{"ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "ln", "stat", "file", "du", "df", "tree", "mktemp", "truncate", "readlink", "realpath", "basename", "dirname", "chmod", "split", "csplit", "dd", "sync"}},
	{Name: "text", Names: []string{"head", "tail", "wc", "sort", "uniq", "cut", "paste", "join", "comm", "tr", "nl", "tac", "rev", "fold", "fmt", "pr", "expand", "unexpand", "column", "shuf", "tsort", "ptx"}},
	{Name: "search", Names: []string{"grep", "egrep", "fgrep", "rg", "find", "xargs", "which"}},
	{Name: "edit", Names: []string{"sed", "awk", "diff", "cmp", "patch", "tee"}},
	{Name: "data", Names: []string{"jq", "seq", "factor", "expr", "bc", "numfmt", "strings", "od", "xxd", "hexdump"}},
	{Name: "check", Names: []string{"md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "b2sum", "cksum", "sum", "base32", "base64", "basenc"}},
	{Name: "pack", Names: []string{"tar", "gzip", "gunzip", "zcat", "zip", "unzip"}},
	{Name: "network", Names: []string{"ifconfig", "hostname"}},
}

// The shell's own that a person types most.
var typedBuiltins = []string{"cd", "pwd", "echo", "printf", "read", "test", "set", "unset", "export", "alias", "type", "source", "history", "jobs", "wait", "help", "exit"}

// The commands that are here, in kinds, with the shell's own first and the rest last. Each stands once.
func CommandGroups() []*CommandGroup {
	names := slices.DeleteFunc(CommandNames(), func(name string) bool { return strings.Contains(name, " ") })
	groups, known := []*CommandGroup{{Name: "shell", Names: typedBuiltins}}, slices.Clone(typedBuiltins)
	for _, kind := range commandKinds {
		group := &CommandGroup{Name: kind.Name}
		for _, name := range kind.Names {
			if slices.Contains(names, name) {
				group.Names = append(group.Names, name)
			}
		}
		groups, known = append(groups, group), append(known, group.Names...)
	}
	return append(groups, &CommandGroup{Name: "more", Names: slices.DeleteFunc(names, func(name string) bool { return slices.Contains(known, name) })})
}

// Whether a name is one of bash's own commands.
func IsBuiltin(name string) bool { return isShellBuiltin(name) || slices.Contains(typedWords, name) }
