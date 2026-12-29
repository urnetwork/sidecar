package bash

import (
	"maps"
	"slices"
	"strings"
)

// What --help begins with, for the commands that do as GNU coreutils 9.7 has them. Scripts ask --version whether date is
// GNU's.
var coreutilsUsages = map[string]string{
	"date": "[OPTION]... [+FORMAT]", "env": "[OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]", "printenv": "[OPTION]... [VARIABLE]...", "id": "[OPTION]... [USER]...", "whoami": "[OPTION]...",
	"groups": "[OPTION]... [USERNAME]...", "logname": "[OPTION]", "uname": "[OPTION]...", "arch": "[OPTION]...", "nproc": "[OPTION]...", "tty": "[OPTION]...", "sleep": "NUMBER[SUFFIX]...",
	"timeout": "[OPTION] DURATION COMMAND [ARG]...", "yes": "[STRING]...", "seq": "[OPTION]... LAST\n  or:  seq [OPTION]... FIRST LAST\n  or:  seq [OPTION]... FIRST INCREMENT LAST",
	"factor": "[OPTION] [NUMBER]...", "numfmt": "[OPTION]... [NUMBER]...", "md5sum": "[OPTION]... [FILE]...", "sha1sum": "[OPTION]... [FILE]...", "sha224sum": "[OPTION]... [FILE]...",
	"sha256sum": "[OPTION]... [FILE]...", "sha384sum": "[OPTION]... [FILE]...", "sha512sum": "[OPTION]... [FILE]...", "b2sum": "[OPTION]... [FILE]...", "cksum": "[OPTION]... [FILE]...",
	"sum": "[OPTION]... [FILE]...", "base64": "[OPTION]... [FILE]", "base32": "[OPTION]... [FILE]", "basenc": "[OPTION]... [FILE]", "od": "[OPTION]... [FILE]...",
}

// The options with --help and --version, which each of coreutils has.
func withAbout(spec optionSpec) optionSpec {
	long := map[string]string{"help": "help", "version": "version"}
	maps.Copy(long, spec.long)
	spec.long = long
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
	self.print("Usage: %s %s\n\n%s\n", self.Name, coreutilsUsages[self.Name], strings.Join(lines, "\n"))
}
