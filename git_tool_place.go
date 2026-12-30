//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The repository that a clone or an init of the git tool names, however the call writes it, as its address (CO-253): read
// right after the arguments and before anything is judged by them, so that the tier, the gate and what the person reads see
// what will be done. A name never becomes an outside host, nor an outside host a name.

package sidecar

import (
	"context"
	"path"
	"slices"
	"strings"
)

// The call's argv, with the repository that it names as its address.
func (self *GitTool) argv(call *HarnessCall, args []byte) ([]string, error) {
	argv, err := gitToolArgv(args)
	if err != nil || self.jj || self.harness == nil || self.harness.network == nil || self.harness.network.Identity() == nil {
		return argv, err
	}
	command, at := gitRemoteWord(argv)
	if at < 0 || gitOutsideText(argv[at]) || command == "init" && !gitPlaceText(argv[at]) {
		return argv, nil
	}
	if strings.HasPrefix(argv[at], gitRemoteScheme) && command == "init" && !strings.Contains(strings.TrimPrefix(argv[at], gitRemoteScheme), "/") {
		// a new repository on the network
		return argv, nil
	}
	network := self.harness.network
	places := harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	repoId, err := places.RepoId(argv[at])
	if err != nil {
		return nil, err
	}
	if _, err := ParseGitRemoteUrl(argv[at]); err == nil {
		// an address as it is, whose clone has the folder it always had
		return argv, nil
	}
	argv = slices.Clone(argv)
	argv[at] = EvsRepoIdUrl(network.Identity(), repoId)
	if command == "clone" && len(gitPositionals(argv[at-1:])) == 1 {
		if directory := gitPlaceDirectory(places, call, repoId, argv[:at]); directory != "" {
			argv = append(argv, directory)
		}
	}
	return argv, nil
}

// The folder of a clone by name: the repository's name, or "" where it has none that a folder may have or the folder is
// there, for the id that git takes then.
func gitPlaceDirectory(places *EvsPlaces, call *HarnessCall, repoId Id, before []string) string {
	name := places.Repo(repoId)
	if strings.HasPrefix(name, repoIdPrefix) || gitCheckPath(name, 0) != nil {
		return ""
	}
	parsed, err := gitParseArgs(append(slices.Clone(before), gitRemoteScheme))
	if err != nil {
		return ""
	}
	held, err := harnessWorkspacePath(path.Join(parsed.Dir, name))
	if err != nil {
		return ""
	}
	if call != nil && call.Workspace() != nil {
		if _, _, err := call.Workspace().Stat(held); err == nil {
			return ""
		}
	}
	return name
}

// Whether text can only be an address outside the network, as git takes them.
func gitOutsideText(text string) bool {
	if strings.HasPrefix(text, gitRemoteScheme) || strings.HasPrefix(text, repoIdPrefix) || isEvsPlaceText(text) {
		return false
	}
	return strings.Contains(text, ":") || strings.Contains(text, "//")
}

// Whether text can only be a repository of the network. A bare word may be a folder to an init.
func gitPlaceText(text string) bool {
	_, err := ParseToolId(text)
	return err == nil || isEvsPlaceText(text)
}

// The clone or init that argv is, and where in it the repository stands; -1 for any other command and for none named.
func gitRemoteWord(argv []string) (command string, at int) {
	for at < len(argv) && strings.HasPrefix(argv[at], "-") {
		if argv[at] == "-C" {
			at += 1
		}
		at += 1
	}
	if len(argv) <= at || argv[at] != "clone" && argv[at] != "init" {
		return "", -1
	}
	command = argv[at]
	positionals := gitPositionals(argv[at:])
	if len(positionals) == 0 {
		return command, -1
	}
	return command, at + positionals[0]
}

// Where the words of a clone or an init stand that are neither its options nor their values. The command is argv's first.
func gitPositionals(argv []string) []int {
	clone := gitArgsCommands["clone"]
	positionals := []int{}
	for at := 1; at < len(argv); at += 1 {
		if slices.ContainsFunc(slices.Concat(clone.flags, clone.passed), func(flag gitArgsFlag) bool { return flag.value && slices.Contains(flag.names, argv[at]) }) {
			at += 1
			continue
		}
		if !strings.HasPrefix(argv[at], "-") {
			positionals = append(positionals, at)
		}
	}
	return positionals
}
