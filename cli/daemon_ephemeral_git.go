// Where an ephemeral daemon keeps its local git tier (§11.11; START-3). A CI job clones, builds and pushes as any device
// does, and git needs trees on disk, though the daemon's own state is in memory alone. They hold what the job's own
// clone on the same disk holds, no key, and go with the daemon.

package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// The start of the name of each ephemeral daemon's directory under the instance's state directory. Each daemon has one
// of its own, since the next may start while the last still closes its Sidecars.
const urEphemeralGitDirectoryPrefix = "ephemeral-git-"

// A new directory under stateDirectory, which only this user reads, and what removes it with all it holds. One that a
// killed ephemeral daemon of the instance left goes first.
func openUrEphemeralGitDirectory(stateDirectory string) (string, func() error, error) {
	left, err := fs.Glob(os.DirFS(stateDirectory), urEphemeralGitDirectoryPrefix+"*")
	if err != nil {
		return "", nil, err
	}
	errs := []error{}
	for _, name := range left {
		errs = append(errs, os.RemoveAll(filepath.Join(stateDirectory, name)))
	}
	if err := errors.Join(errs...); err != nil {
		return "", nil, err
	}
	directory, err := os.MkdirTemp(stateDirectory, urEphemeralGitDirectoryPrefix)
	if err != nil {
		return "", nil, err
	}
	return directory, func() error { return os.RemoveAll(directory) }, nil
}
