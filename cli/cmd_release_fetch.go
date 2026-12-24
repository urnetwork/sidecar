// ur release fetch (owner decision 1149): the newest release of ur from github.com/urnetwork/sidecar/releases, or some of
// its files, taken by exactly ur update's check and written to a new directory. Whatever copies a release somewhere
// else asks it, so nothing of ours has a second, weaker check: ur.io's build, for the files its pages need, and build's
// ur-channels.zsh and ur-cloud-publish.zsh.
//
//	ur release fetch <dir> [<file>...]
//
//	check     cmd_update_check.go's, with the person's floor: a release older than one seen before is refused
//	write     <dir>, which must not exist, holding ur-release.json, SHA256SUMS, its signatures, the key statements the
//	          release carries, and each named file, downloaded by its signed size
//	verify    ur release verify's check over what was written, and only then the directory gets its name
//
// It prints the release's version alone, so a script can read it. Its exit is 3 while no release is published, 1 for any
// refusal or failure, and nothing is left at <dir> unless it is 0. It installs nothing.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/docopt/docopt-go"
)

// The exit of ur release fetch while no release is published.
const urReleaseFetchExitNone = 3

func runUrReleaseFetch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	files, _ := options["<file>"].([]string)
	version, err := cli.updater().fetchRelease(ctx, urOptionString(options, "<dir>"), files)
	if errors.Is(err, errUrUpdateNoRelease) {
		return &urExitError{code: urReleaseFetchExitNone, err: err}
	}
	if err != nil {
		return err
	}
	cli.printf("%s\n", version)
	return nil
}

// Fetches and checks the newest release into directory, with files beside its signed sums, answering its version.
func (self *urUpdater) fetchRelease(ctx context.Context, directory string, files []string) (string, error) {
	if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s is there already: name a directory that is not", directory)
	}
	result, err := self.checkRelease(ctx)
	if err != nil {
		return "", err
	}
	version := result.version
	for _, name := range files {
		if _, listed := result.sums[name]; !listed {
			return "", fmt.Errorf("refused: ur %s's signed SHA256SUMS lists no %q", version.text, name)
		}
		if _, sized := result.statement.Sizes[name]; !sized && name != urUpdateStatementName {
			return "", fmt.Errorf("refused: ur %s's ur-release.json lists no size for %s", version.text, name)
		}
	}
	keys, err := self.host.releaseKeys(self.settings)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(directory), 0o755); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(filepath.Dir(directory), ".ur-release-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	// what the check read, kept as it was sent; the verification below reads it again from the disk
	write := func(name string, limit int64, required bool) (bool, error) {
		data, found, err := self.fetchOptional(ctx, self.settings.releaseFileUrl(version, name), name, limit)
		if err != nil {
			return false, err
		}
		if !found {
			if required {
				return false, fmt.Errorf("refused: the release has no %s", name)
			}
			return false, nil
		}
		return true, os.WriteFile(filepath.Join(work, name), data, 0o644)
	}
	if _, err := write(urUpdateStatementName, self.settings.StatementByteCount, true); err != nil {
		return "", err
	}
	if _, err := write(urReleaseSumsName, self.settings.SumsByteCount, true); err != nil {
		return "", err
	}
	for _, name := range keys.signatureNames() {
		if _, err := write(name, self.settings.SignatureByteCount, true); err != nil {
			return "", err
		}
	}
	for number := urReleaseKeyPairNumber + 1; number <= urReleaseKeyPairNumber+self.settings.KeyStatementCount; number += 1 {
		found, err := write(urReleaseKeyStatementName(number), self.settings.KeyStatementByteCount, false)
		if err != nil {
			return "", err
		}
		if !found {
			break
		}
	}
	for _, name := range files {
		if name == urUpdateStatementName {
			continue
		}
		if err := self.download(ctx, self.settings.releaseFileUrl(version, name), name, filepath.Join(work, name), result.statement.Sizes[name]); err != nil {
			return "", err
		}
		if err := os.Chmod(filepath.Join(work, name), 0o644); err != nil {
			return "", err
		}
	}
	verified, err := urReleaseVerifyDirectory(ctx, self.settings, work, keys)
	if err != nil {
		return "", err
	}
	for _, name := range append([]string{urUpdateStatementName}, files...) {
		if !slices.Contains(verified, name+": good") {
			return "", fmt.Errorf("refused: %s is not one of the files ur %s's signed SHA256SUMS lists", name, version.text)
		}
	}
	if err := os.Chmod(work, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(work, directory); err != nil {
		return "", err
	}
	return version.text, nil
}
