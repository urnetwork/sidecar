//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
)

// The folder that a script runs a command from.
type harnessScriptFolder struct{}

// ctx for a command that a script runs from folder, as the shell names it.
func WithHarnessScriptFolder(ctx context.Context, folder string) context.Context {
	return context.WithValue(ctx, harnessScriptFolder{}, folder)
}

// The folder that ctx's command is run from, "" for a command that no script runs.
func HarnessScriptFolder(ctx context.Context) string {
	folder, _ := ctx.Value(harnessScriptFolder{}).(string)
	return folder
}

// The words of a git or a jj that a script runs, with the folder that the script went to as their -C. One that names its
// folder itself stays, and so does a clone from a folder of the network, which goes to the workspace's root.
func harnessScriptGitWords(ctx context.Context, words []string) []string {
	folder := HarnessScriptFolder(ctx)
	if len(words) < 2 || words[0] != HarnessToolGit && words[0] != HarnessToolJj || folder == "" || folder == harnessShellFolder {
		return words
	}
	at := 1
	for ; at < len(words) && strings.HasPrefix(words[at], "-"); at += 1 {
		if words[at] != "--no-pager" && words[at] != "-P" {
			return words
		}
	}
	if words[0] == HarnessToolJj && at+1 < len(words) && words[at] == "git" {
		at += 1
	}
	if len(words) <= at || words[at] == "clone" && !harnessInShellFolder(folder) {
		return words
	}
	return append([]string{words[0], "-C", folder}, words[1:]...)
}
