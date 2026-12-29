package bash

import (
	"maps"
	"slices"
	"strings"
)

// What --help begins with, for the commands that do as GNU coreutils 9.7 has them: the forms of a call, with | between
// them. Scripts ask --version whether a command is GNU's.
var coreutilsUsages = map[string]string{
	"arch": "[OPTION]...", "b2sum": "[OPTION]... [FILE]...", "base32": "[OPTION]... [FILE]", "base64": "[OPTION]... [FILE]", "basename": "NAME [SUFFIX]|OPTION... NAME...",
	"basenc": "[OPTION]... [FILE]", "cat": "[OPTION]... [FILE]...", "chgrp": "[OPTION]... GROUP FILE...|[OPTION]... --reference=RFILE FILE...",
	"chmod": "[OPTION]... MODE[,MODE]... FILE...|[OPTION]... OCTAL-MODE FILE...|[OPTION]... --reference=RFILE FILE...",
	"chown": "[OPTION]... [OWNER][:[GROUP]] FILE...|[OPTION]... --reference=RFILE FILE...", "cksum": "[OPTION]... [FILE]...", "comm": "[OPTION]... FILE1 FILE2",
	"cp": "[OPTION]... [-T] SOURCE DEST|[OPTION]... SOURCE... DIRECTORY|[OPTION]... -t DIRECTORY SOURCE...", "csplit": "[OPTION]... FILE PATTERN...", "cut": "OPTION... [FILE]...",
	"date": "[OPTION]... [+FORMAT]", "dd": "[OPERAND]...|OPTION", "df": "[OPTION]... [FILE]...", "dir": "[OPTION]... [FILE]...", "dirname": "[OPTION] NAME...",
	"du": "[OPTION]... [FILE]...|[OPTION]... --files0-from=F", "env": "[OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]", "expand": "[OPTION]... [FILE]...",
	"factor": "[OPTION] [NUMBER]...", "fmt": "[-WIDTH] [OPTION]... [FILE]...", "fold": "[OPTION]... [FILE]...", "groups": "[OPTION]... [USERNAME]...", "head": "[OPTION]... [FILE]...",
	"id": "[OPTION]... [USER]...", "install": "[OPTION]... [-T] SOURCE DEST|[OPTION]... SOURCE... DIRECTORY|[OPTION]... -t DIRECTORY SOURCE...|[OPTION]... -d DIRECTORY...",
	"join": "[OPTION]... FILE1 FILE2", "link": "FILE1 FILE2|OPTION",
	"ln": "[OPTION]... [-T] TARGET LINK_NAME|[OPTION]... TARGET|[OPTION]... TARGET... DIRECTORY|[OPTION]... -t DIRECTORY TARGET...", "logname": "[OPTION]", "ls": "[OPTION]... [FILE]...",
	"md5sum": "[OPTION]... [FILE]...", "mkdir": "[OPTION]... DIRECTORY...", "mkfifo": "[OPTION]... NAME...", "mknod": "[OPTION]... NAME TYPE [MAJOR MINOR]",
	"mktemp": "[OPTION]... [TEMPLATE]", "mv": "[OPTION]... [-T] SOURCE DEST|[OPTION]... SOURCE... DIRECTORY|[OPTION]... -t DIRECTORY SOURCE...",
	"nl": "[OPTION]... [FILE]...", "nproc": "[OPTION]...", "numfmt": "[OPTION]... [NUMBER]...", "od": "[OPTION]... [FILE]...",
	"paste": "[OPTION]... [FILE]...", "pathchk": "[OPTION]... NAME...", "pr": "[OPTION]... [FILE]...", "printenv": "[OPTION]... [VARIABLE]...",
	"ptx": "[OPTION]... [INPUT]...   (without -G)|-G [OPTION]... [INPUT [OUTPUT]]", "pwd": "[OPTION]...", "readlink": "[OPTION]... FILE...", "realpath": "[OPTION]... FILE...",
	"rm": "[OPTION]... [FILE]...", "rmdir": "[OPTION]... DIRECTORY...", "seq": "[OPTION]... LAST|[OPTION]... FIRST LAST|[OPTION]... FIRST INCREMENT LAST",
	"sha1sum": "[OPTION]... [FILE]...", "sha224sum": "[OPTION]... [FILE]...", "sha256sum": "[OPTION]... [FILE]...", "sha384sum": "[OPTION]... [FILE]...",
	"sha512sum": "[OPTION]... [FILE]...", "shred": "[OPTION]... FILE...", "shuf": "[OPTION]... [FILE]|-e [OPTION]... [ARG]...|-i LO-HI [OPTION]...", "sleep": "NUMBER[SUFFIX]...",
	"sort": "[OPTION]... [FILE]...|[OPTION]... --files0-from=F", "split": "[OPTION]... [FILE [PREFIX]]", "stat": "[OPTION]... FILE...",
	"sum": "[OPTION]... [FILE]...", "sync": "[OPTION] [FILE]...", "tac": "[OPTION]... [FILE]...", "tail": "[OPTION]... [FILE]...", "tee": "[OPTION]... [FILE]...",
	"timeout": "[OPTION] DURATION COMMAND [ARG]...", "touch": "[OPTION]... FILE...", "tr": "[OPTION]... STRING1 [STRING2]", "truncate": "OPTION... FILE...", "tsort": "[OPTION] [FILE]",
	"tty": "[OPTION]...", "uname": "[OPTION]...", "unexpand": "[OPTION]... [FILE]...", "uniq": "[OPTION]... [INPUT [OUTPUT]]", "unlink": "FILE|OPTION", "vdir": "[OPTION]... [FILE]...",
	"wc": "[OPTION]... [FILE]...|[OPTION]... --files0-from=F", "whoami": "[OPTION]...", "yes": "[STRING]...",
}

// The options with --help and --version, which each of coreutils has.
func withAbout(spec optionSpec) optionSpec {
	long := map[string]string{"help": "help", "version": "version"}
	maps.Copy(long, spec.long)
	spec.long = long
	if spec.order != "" {
		spec.order += " help version"
	}
	return spec
}

// Answers --help with the options that the command takes, and --version with whose it does as.
func (self *Call) aboutCoreutils(kind string, spec optionSpec) {
	if kind == "version" {
		self.print("%s (ur bash), as in GNU coreutils 9.7\n", self.Name)
		return
	}
	names := map[string][]string{}
	for i, letter := range spec.short {
		if letter != ':' {
			names[string(letter)] = []string{"-" + spec.short[i:i+1]}
		}
	}
	for _, long := range slices.Sorted(maps.Keys(spec.long)) {
		plain := strings.TrimRight(long, "=?")
		text := "--" + plain + map[string]string{"=": "=VALUE", "?": "[=VALUE]"}[long[len(plain):]]
		names[spec.long[long]] = append(names[spec.long[long]], text)
	}
	lines := []string{}
	for _, same := range names {
		indent := "  "
		if strings.HasPrefix(same[0], "--") {
			indent = "      "
		}
		lines = append(lines, indent+strings.Join(same, ", "))
	}
	slices.SortFunc(lines, func(a string, b string) int {
		return strings.Compare(strings.ToLower(strings.TrimLeft(a, " -")), strings.ToLower(strings.TrimLeft(b, " -")))
	})
	forms := strings.ReplaceAll(coreutilsUsages[self.Name], "|", "\n  or:  "+self.Name+" ")
	self.print("Usage: %s %s\n\n%s\n", self.Name, forms, strings.Join(lines, "\n"))
}
