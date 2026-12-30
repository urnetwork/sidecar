//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The repository that a clone or an init of the git tool names, however the call writes it, as its address (CO-253): read
// right after the arguments and before anything is judged by them, so that the tier, the gate and what the person reads see
// what will be done. A name never becomes an outside host, nor an outside host a name.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A clone of a repository whose files are saved as they are written, which Git has none of.
var errGitToolFiles = errors.New("a repository of files has no clone")

// The call's argv, with the repository that it names as its address, or as the folder that git runs in (git_tool_folder.go).
func (self *GitTool) argv(call *HarnessCall, args []byte) ([]string, error) {
	argv, err := gitToolArgv(args)
	if err != nil || self.harness == nil || self.harness.network == nil || self.harness.network.Identity() == nil {
		return argv, err
	}
	if argv, err = self.inFolder(call, argv); err != nil || self.jj {
		return argv, err
	}
	if _, err := gitParseArgs(argv); errors.As(err, new(*GitUnsupportedError)) {
		// a flag that isn't there is what is wrong, and not what stands after it
		return argv, nil
	}
	command, at := gitRemoteWord(argv)
	if at < 0 || gitOutsideText(argv[at]) {
		return argv, nil
	}
	if command == "init" && !gitPlaceText(argv[at]) {
		return gitInitFolder(call, argv, at), nil
	}
	if strings.HasPrefix(argv[at], gitRemoteScheme) && command == "init" && !strings.Contains(strings.TrimPrefix(argv[at], gitRemoteScheme), "/") {
		// a new repository on the network
		return argv, nil
	}
	network := self.harness.network
	places := harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	repoId, err := places.RepoId(argv[at])
	if command == "init" && errors.Is(err, ErrRepoNameUnknown) {
		return nil, gitInitAbsent(call, places, argv[at])
	}
	if elsewhere := (*EvsPlaceNetworkError)(nil); command == "clone" && errors.As(err, &elsewhere) && elsewhere.Own != "" {
		text := "nothing was cloned: no network here is called " + harnessListedNames([]string{elsewhere.Given})
		repos := harnessGitFolders(context.Background(), network, self.harness.clock.Now())
		if elsewhere.Here != "" && slices.Contains(repos, elsewhere.Here) || len(repos) == 1 {
			folder := cmp.Or(elsewhere.Here, repos[0])
			text += ". The repository is " + harnessShownName(folder) + ", and git works there: git -C " + harnessNoteWord(folder) + " status"
		} else if elsewhere.Here != "" {
			text += ". There is " + harnessShownName(elsewhere.Here)
		} else if len(repos) != 0 {
			text += ". There " + evsAre(repos) + ", and git works there: git -C " + harnessNoteWord(repos[0]) + " status"
		}
		return nil, refusalSaying(elsewhere, text)
	}
	if err != nil {
		return nil, err
	}
	if kind, readable := places.kinds()[repoId]; command == "clone" && readable && EvsRepoKindHasRemote(kind) {
		if remote := network.EvsRepoRemotes(map[Id]protocol.RepoKind{repoId: kind})[repoId]; remote.RefMode == scriptRefModeFile {
			folder := places.Path(repoId, "")
			return nil, refusalSaying(errGitToolFiles, "nothing was cloned: "+harnessShownName(folder)+" is a repository of files, which are read and written there as they stand")
		}
	}
	if remote, err := ParseGitRemoteUrl(argv[at]); err == nil && !strings.HasPrefix(remote.Network, "<") {
		// an address as it is, whose clone has the folder it always had
		return argv, nil
	}
	argv = slices.Clone(argv)
	argv[at] = EvsRepoIdUrl(network.Identity(), repoId)
	if command == "clone" && len(gitPositionals(argv[at-1:])) == 1 {
		if directory := gitPlaceDirectory(places, repoId, argv[:at]); directory != "" {
			argv = append(argv, directory)
		}
	}
	return argv, nil
}

// argv of an init whose folder stands at at, as git takes one, with that folder as its -C.
func gitInitFolder(call *HarnessCall, argv []string, at int) []string {
	folder, rest := argv[at], slices.Delete(slices.Clone(argv), at, at+1)
	held, isWhole := "", false
	if call != nil {
		held, isWhole = harnessShellPath(call.Workspace(), folder)
	}
	if isWhole {
		folder = held
	}
	if rest[0] == "-C" {
		if !isWhole {
			folder = path.Join(rest[1], folder)
		}
		rest = rest[2:]
	}
	return append([]string{"-C", folder}, rest...)
}

// The folder of a clone by name: the repository's name, there already or not, or "" where it has none that a folder may
// have, for the id that git takes then.
func gitPlaceDirectory(places *EvsPlaces, repoId Id, before []string) string {
	name := places.Repo(repoId)
	if strings.HasPrefix(name, repoIdPrefix) || gitCheckPath(name, 0) != nil {
		return ""
	}
	parsed, err := gitParseArgs(append(slices.Clone(before), gitRemoteScheme))
	if err != nil {
		return ""
	}
	if _, err := harnessWorkspacePath(path.Join(parsed.Dir, name)); err != nil {
		return ""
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
