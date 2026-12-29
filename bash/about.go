package bash

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Answers --help and --version for a command that does as GNU's of a release does. usage is what it is called with, and
// --help lists the options that it takes.
func (self *Call) about(parsed *options, spec optionSpec, usage string, release string) int {
	if parsed.last("help", "version", "V", "v") != "help" && release != "" {
		return self.print("%s (ur bash), as in GNU %s %s\n", self.Name, self.Name, release)
	}
	means := map[string][]string{}
	for long, short := range spec.long {
		plain := strings.TrimRight(long, "=?")
		text := "--" + plain
		switch long[len(plain):] {
		case "=":
			text += "=VALUE"
		case "?":
			text += "[=VALUE]"
		}
		if short != "" {
			means[short] = append(means[short], text)
		}
	}
	lines := []string{}
	for _, short := range slices.Sorted(maps.Keys(means)) {
		slices.Sort(means[short])
		text := "      " + strings.Join(means[short], ", ")
		if len(short) == 1 && strings.Contains(spec.short, short) {
			text = "  -" + short + ", " + strings.Join(means[short], ", ")
		}
		lines = append(lines, text)
	}
	for i := range len(spec.short) {
		if letter := spec.short[i : i+1]; letter != ":" && means[letter] == nil {
			lines = append(lines, "  -"+letter)
		}
	}
	slices.SortFunc(lines, func(a string, b string) int {
		return strings.Compare(strings.ToLower(strings.TrimLeft(a, " -")), strings.ToLower(strings.TrimLeft(b, " -")))
	})
	return self.print("%s\n\n%s\n", usage, fmt.Sprint(strings.Join(lines, "\n")))
}
