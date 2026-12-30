//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Which front end the agents on this device work in their repositories with (DESIGN-THIRD-PASS.md 52.4): git, or ur jj
// where the person chose it. The bench has not run, so nobody is given jj by itself. A run has one of them, never both.
// The choice is the network's local state's, the person's alone to change (git.front), and holds for the agents of the
// Harness that opens next, which is when the daemon starts again. An agents' enclave has git.

package sidecar

import (
	"errors"
)

const (
	// Stands in the git tool's local state where the person chose jj.
	gitFrontJjName = "front-jj"

	harnessJjDescription = "Runs jj in your workspace with the arguments you give, as argv: the bundled ur jj on a git " +
		"repository of the network or a clone of one. Your files are the change @; every command takes them in first, with nothing to " +
		"add. It takes status, diff, show, log, evolog, file list, file show, describe, new, commit, edit, squash, abandon, " +
		"restore, rebase, undo, op log, op restore, bookmark, git fetch, git push, workspace add, list and forget; anything " +
		"else answers what is supported. Give messages with -m. A file that holds a secret is left out and named. -R names " +
		"the folder, /evs/<repository> for one of the network. Output past 256 KiB is cut."
	harnessJjSchema = `{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"},` +
		`"description":"jj's arguments after jj, as argv: [\"log\", \"-r\", \"@-\"]"}},"required":["args"],"additionalProperties":false}`
)

// Registers the jj tool beside git's.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolJj,
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.profile() == HarnessProfileEnclave {
				return nil, ErrHarnessToolOff
			}
			network, ok := harness.network.(*harnessSidecarNetwork)
			if !ok || network == nil || network.sidecar == nil {
				return nil, ErrHarnessToolOff
			}
			if chosen, err := gitFrontJj(network.sidecar.LocalStore()); err != nil || !chosen {
				return nil, errors.Join(ErrHarnessToolOff, err)
			}
			tool := NewGitTool(harness, nil)
			tool.jj = true
			return tool, nil
		},
	})
}

// The front end's name.
func gitFrontName(jj bool) string {
	if jj {
		return HarnessToolJj
	}
	return HarnessToolGit
}

// The directory of store the choice stands in, the unsupported counts' own.
func gitFrontStore(store SidecarStore) (SidecarStore, error) {
	if store == nil {
		return nil, ErrSidecarStoreAbsent
	}
	return store.Directory(gitCountsDirectory, gitCountsDirectory)
}

// Whether the person chose jj.
func gitFrontJj(store SidecarStore) (bool, error) {
	directory, err := gitFrontStore(store)
	if err != nil {
		return false, err
	}
	reader, err := directory.Open(gitFrontJjName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, reader.Close()
}

// Keeps the person's choice.
func setGitFrontJj(store SidecarStore, jj bool) error {
	directory, err := gitFrontStore(store)
	if err != nil {
		return err
	}
	if !jj {
		return directory.Remove(gitFrontJjName)
	}
	writer, err := directory.Create(gitFrontJjName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("jj\n")); err != nil {
		return err
	}
	return writer.Commit()
}
