//go:build !ios_extension && !sidecar_http

// Commands share one tool, and their memory differs by orders of magnitude
// (§35.15). Each program and its task keeps a measured peak of its own.
package sidecar

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	harnessCommandAssignment = &lazyRegexp{expression: `^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_./:,=+-]*$`}
	harnessCommandProgram    = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`)
	})
	harnessCommandTask = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[a-z][a-z0-9:_-]{0,31}$`)
	})
	// Programs whose first word names the work they do.
	harnessCommandTasks = []string{"bazel", "bun", "cargo", "deno", "dotnet", "go", "gradle", "just", "make", "mvn", "ninja", "npm", "pnpm", "swift", "yarn"}
)

// The kind of the script's first command, "bash go test". Only the host's
// own history reads it. A script that does not read plainly stays "bash".
func harnessCommandKind(args []byte) string {
	var call struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(args, &call) != nil {
		return harnessToolBash
	}
	for _, line := range strings.FieldsFunc(call.Command, func(r rune) bool { return r == '\n' || r == ';' || r == '&' || r == '|' }) {
		words := strings.Fields(line)
		for len(words) > 0 && harnessCommandAssignment.MatchString(words[0]) {
			words = words[1:]
		}
		if len(words) == 0 || slices.Contains([]string{"cd", "export", "set"}, words[0]) {
			continue
		}
		program := path.Base(words[0])
		if !harnessCommandProgram().MatchString(program) {
			break
		}
		kind := harnessToolBash + " " + program
		words = words[1:]
		if len(words) > 1 && words[0] == "run" {
			words = words[1:]
		}
		if slices.Contains(harnessCommandTasks, program) && len(words) > 0 && harnessCommandTask().MatchString(words[0]) {
			kind += " " + words[0]
		}
		return kind
	}
	return harnessToolBash
}

// Commands are like work to each other, and so are calls to the device's own models, so a mentor's first advice need
// not wait for the turn it is asked beside to end. Any other kind is like itself only.
func harnessLikeWork(a, b string) bool {
	command := func(kind string) bool { return kind == harnessToolBash || strings.HasPrefix(kind, harnessToolBash+" ") }
	model := func(kind string) bool { return strings.HasPrefix(kind, "model/") }
	return a == b || command(a) && command(b) || model(a) && model(b)
}

// A kind no host has measured takes the largest peak measured for like work.
// That guess is only a margin, so it never says that this host is too small.
func (self *HarnessHostPool) likeDemandWithLock(host *harnessHost, kind string, now time.Time) (int64, float64) {
	var memory int64
	var cpu float64
	for _, other := range self.hosts {
		for name, history := range other.history {
			if harnessLikeWork(name, kind) {
				peak, average := history.demand(now, self.settings)
				memory, cpu = max(memory, peak), max(cpu, average)
			}
		}
	}
	return min(memory, max(0, harnessHostRoom(host.sample.Total, host.sample.Total, self.settings.MemoryMargin))), cpu
}

// Forget each command whose last measurement has expired, since a run may
// name any number of them.
func (self *harnessHost) pruneHistory(now time.Time, settings HarnessHostSettings) {
	for kind, history := range self.history {
		live := !harnessLikeWork(kind, harnessToolBash) || now.Sub(history.raisedAt) < settings.PeakHistory
		for _, window := range history.windows {
			live = live || now.Sub(window.at) < settings.PeakHistory
		}
		if !live {
			delete(self.history, kind)
		}
	}
}
