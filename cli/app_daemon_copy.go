// The copy a daemon of the URnetwork app's ur runs from on Windows (§5.8, §18.4). Windows does not replace the file of a
// running program: an update of the app would end the daemon and what it runs, or, for a daemon of another signed-in
// person, leave the old ur in place until the computer restarts. So the app's installed ur starts its daemon from a
// copy under the person's own cache, and the daemon watches the installed one (daemon_update.go) and ends at its idle
// minute once that is another release.
//
//	<cache>/app/<digest>/ur.exe, ur-engine.exe, its library
//		named by the files' content, so a copy is of one release alone, and written whole, by one rename
//
// A copy no daemon runs from is removed once a newer one is made.

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

const urAppCopyProgramName = "ur.exe"

// The files of a copy: ur first, and what ur looks for beside itself, the engine and its library where goarch has them.
func urAppCopyNames(goarch string) ([]string, error) {
	engineNames, err := sidecar.InferEngineFileNames("windows/" + goarch)
	if err != nil {
		return nil, err
	}
	return append([]string{urAppCopyProgramName, "ur-engine.exe"}, engineNames...), nil
}

// The app's installed ur and the copy of it to run a daemon from, both empty where the daemon runs from ur itself: on
// every system but Windows, and for a ur that is not the app's.
func (self *urAppDaemon) copyProgram() (program string, copied string, returnErr error) {
	updater := self.cli.updater()
	if updater.host.goos != "windows" {
		return "", "", nil
	}
	program, err := updater.host.executable()
	if err != nil {
		return "", "", err
	}
	if !urAppShipped(updater.host.goos, program, updater.settings) {
		return "", "", nil
	}
	cacheDirectory, err := updater.host.cacheDirectory(self.cli)
	if err != nil {
		return "", "", err
	}
	names, err := urAppCopyNames(updater.host.goarch)
	if err != nil {
		return "", "", err
	}
	copied, err = copyUrAppProgram(names, filepath.Dir(program), filepath.Join(filepath.Dir(cacheDirectory), "app"))
	if err != nil {
		return "", "", err
	}
	return program, copied, nil
}

// Copies the programs names of from into their folder of root, unless it holds them already, and answers the copied ur's
// path.
func copyUrAppProgram(names []string, from string, root string) (string, error) {
	digest, err := urAppCopyDigest(names, from)
	if err != nil {
		return "", err
	}
	folder := filepath.Join(root, digest)
	if found, err := urAppCopyDigest(names, folder); err == nil && found == digest {
		return filepath.Join(folder, urAppCopyProgramName), nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	temporary, err := os.MkdirTemp(root, ".copy-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temporary)
	for _, name := range names {
		if err := copyUrAppFile(filepath.Join(from, name), filepath.Join(temporary, name)); err != nil && !(name != urAppCopyProgramName && errors.Is(err, os.ErrNotExist)) {
			return "", err
		}
	}
	// what was read again names the folder: the app's update may have come between
	if digest, err = urAppCopyDigest(names, temporary); err != nil {
		return "", err
	}
	folder = filepath.Join(root, digest)
	if err := os.Rename(temporary, folder); err != nil {
		// one is there, whole from another start at this moment, or broken: no daemon runs from a broken one
		if found, foundErr := urAppCopyDigest(names, folder); foundErr != nil || found != digest {
			if removeErr := os.RemoveAll(folder); removeErr != nil {
				return "", errors.Join(err, removeErr)
			}
			if err := os.Rename(temporary, folder); err != nil {
				return "", err
			}
		}
	}
	removeUrAppCopies(root, digest)
	return filepath.Join(folder, urAppCopyProgramName), nil
}

// The content of folder's files names, in hex.
func urAppCopyDigest(names []string, folder string) (string, error) {
	digest := sha256.New()
	for i, name := range names {
		content := sha256.New()
		file, err := os.Open(filepath.Join(folder, name))
		if errors.Is(err, os.ErrNotExist) && 0 < i {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = io.Copy(content, file)
		file.Close()
		if err != nil {
			return "", err
		}
		digest.Write([]byte(name))
		digest.Write(content.Sum(nil))
	}
	return hex.EncodeToString(digest.Sum(nil)[:16]), nil
}

func copyUrAppFile(from string, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if _, err = io.Copy(target, source); err == nil {
		err = target.Sync()
	}
	return errors.Join(err, target.Close())
}

// Removes the copies of other releases. ur.exe goes first: Windows refuses that for one a daemon runs, and then its
// folder stays whole.
func removeUrAppCopies(root string, keep string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		// a copy under way is its own start's to remove
		if entry.Name() == keep || entry.Name()[0] == '.' {
			continue
		}
		folder := filepath.Join(root, entry.Name())
		if err := os.Remove(filepath.Join(folder, urAppCopyProgramName)); err == nil || errors.Is(err, os.ErrNotExist) {
			os.RemoveAll(folder)
		}
	}
}
