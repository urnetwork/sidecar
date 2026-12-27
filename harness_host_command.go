//go:build !ios_extension && !sidecar_http

// What the call order and the scheduler read from a shell command without
// running it (DESIGN-COMPUTE §34.6, §35.15): the directory it runs in, and
// whether it is a test run, which may be stopped and started over. Where a
// command doesn't say, it is its whole workspace's and never started over.
package sidecar

import (
	"path"
	"slices"
	"strings"
)

// The programs whose first plain argument names the one task they run.
var harnessTaskPrograms = map[string]bool{
	"go": true, "cargo": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "deno": true, "bazel": true, "dotnet": true, "swift": true,
}

// The programs each of whose plain arguments is one more thing to do.
var harnessTargetPrograms = map[string]bool{
	"make": true, "ninja": true, "gradle": true, "gradlew": true, "mvn": true, "mvnw": true,
}

// The programs that only run tests.
var harnessTestPrograms = map[string]bool{
	"pytest": true, "ctest": true, "jest": true, "vitest": true, "mocha": true, "rspec": true, "phpunit": true,
	"tox": true, "nox": true, "nextest": true,
}

// Split a leading "cd <dir> &&" from the command it leads. The directory is
// a plain relative path, and the rest names nothing outside it.
func harnessCommandDirectory(command string) (directory, rest string, ok bool) {
	after, found := strings.CutPrefix(strings.TrimSpace(command), "cd ")
	if !found {
		return "", command, false
	}
	directory, rest, found = strings.Cut(after, "&&")
	directory, rest = strings.TrimSpace(directory), strings.TrimSpace(rest)
	if !found || directory == "" || rest == "" || strings.ContainsAny(directory, " \t\n;&|`$(){}<>\\'\"*?[~") ||
		strings.HasPrefix(directory, "-") || path.IsAbs(directory) {
		return "", command, false
	}
	held, err := harnessWorkspacePath(directory)
	if err != nil || held == "." {
		return "", command, false
	}
	// A variable, a substitution, a parent or an absolute path can reach the
	// rest of the workspace.
	if strings.ContainsAny(rest, "$`~") {
		return "", command, false
	}
	for _, word := range harnessCommandWords(rest) {
		if path.IsAbs(word) || word == "cd" || word == "pushd" || slices.Contains(strings.Split(word, "/"), "..") {
			return "", command, false
		}
	}
	return held, rest, true
}

// The command's words, those inside quotes, assignments and lists too.
func harnessCommandWords(command string) []string {
	return strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\n\r'\"=:,;&|(){}<>", r) })
}

// Whether a word of the command names git, by itself or by a path to it.
func harnessNamesGit(command string) bool {
	return slices.ContainsFunc(harnessCommandWords(command), func(word string) bool { return path.Base(word) == "git" })
}

// Whether the command is one test run, alone or piped into readers, whose
// repeat has no effect but its own.
func harnessTestCommand(command string) bool {
	_, rest, _ := harnessCommandDirectory(command)
	// a duplicated descriptor is part of a redirect, not a second command
	rest = strings.ReplaceAll(rest, "2>&1", "")
	if strings.ContainsAny(rest, ";&`\n") || strings.Contains(rest, "$(") || strings.Contains(rest, "||") || strings.Contains(rest, humanOpen) {
		return false
	}
	stages := strings.Split(rest, "|")
	for _, stage := range stages[1:] {
		words := strings.Fields(stage)
		if len(words) == 0 || !harnessReadOnlyCommands[words[0]] && words[0] != "tee" {
			return false
		}
	}
	words := strings.Fields(stages[0])
	for len(words) > 0 && strings.Contains(words[0], "=") {
		words = words[1:]
	}
	if len(words) == 0 || strings.ContainsAny(words[0], "'\"<>(){}$*?[") {
		return false
	}
	program := path.Base(words[0])
	if harnessTestPrograms[program] {
		return true
	}
	if (program == "python" || program == "python3") && len(words) > 2 && words[1] == "-m" {
		return harnessTestPrograms[words[2]] || words[2] == "unittest"
	}
	tasks := slices.DeleteFunc(slices.Clone(words[1:]), func(word string) bool { return strings.HasPrefix(word, "-") })
	if len(tasks) > 1 && tasks[0] == "run" && slices.Contains([]string{"npm", "pnpm", "yarn", "bun"}, program) {
		tasks = tasks[1:]
	}
	if len(tasks) == 0 || !harnessTaskPrograms[program] && (!harnessTargetPrograms[program] || len(tasks) != 1) {
		return false
	}
	name, _, _ := strings.Cut(strings.NewReplacer("_", "-", ":", "-").Replace(tasks[0]), "-")
	return slices.Contains([]string{"test", "tests", "check", "nextest"}, name)
}
