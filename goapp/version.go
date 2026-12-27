// Go versions as a go.mod writes them: 1.27, 1.27.5, 1.27rc1.

package goapp

import (
	"strconv"
	"strings"
)

// The minor version of Go 1, or false for text that is no version of it.
func goMinorVersion(version string) (int, bool) {
	rest, ok := strings.CutPrefix(version, "1.")
	if !ok {
		return 0, false
	}
	end := 0
	for end < len(rest) && '0' <= rest[end] && rest[end] <= '9' {
		end += 1
	}
	minor, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return minor, end == len(rest) || strings.HasPrefix(rest[end:], ".") || strings.HasPrefix(rest[end:], "rc") || strings.HasPrefix(rest[end:], "beta")
}
