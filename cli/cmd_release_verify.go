// ur release verify (DESIGN §4.10, D-REPO-12; owner decision 1149): checks a directory holding a release's files, as they
// are downloaded from github.com/urnetwork/sidecar/releases: SHA256SUMS with both its signatures, and every file beside
// them that the sums list.
//
//	ur release verify <dir>
//
// It asks the same keys as ur update (cmd_update_keys.go), and a release with a signature missing or bad is refused.
//
// Once everything passes it prints the commit of github.com/urnetwork/sidecar that ur-release.json says ur was built
// from, so anyone can build it again.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/connect/releasesig"
)

// A release's signed sums.
const urReleaseSumsName = "SHA256SUMS"

func init() {
	registerUrCommand(&urCommand{
		name:    "release",
		usage:   "  ur release verify <dir>\n  ur release fetch <dir> [<file>...]",
		summary: "check a release's SHA256SUMS against both release keys, and the files it lists, or fetch the newest release checked so",
		run:     runUrRelease,
	})
}

func runUrRelease(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "fetch") {
		return runUrReleaseFetch(ctx, cli, options)
	}
	return runUrReleaseVerify(ctx, cli, options)
}

func runUrReleaseVerify(ctx context.Context, cli *urCli, options docopt.Opts) error {
	updater := cli.updater()
	verified, err := urReleaseVerifyDirectory(ctx, updater.settings, urOptionString(options, "<dir>"), updater.host.releaseKeys)
	if err != nil {
		return err
	}
	for _, line := range verified {
		cli.printf("%s\n", line)
	}
	return nil
}

// Checks directory's SHA256SUMS against both kinds of keys, then each listed file present beside it, answering a line per
// check for the person. Any failure refuses the whole release.
func urReleaseVerifyDirectory(ctx context.Context, settings *urUpdateSettings, directory string, keys releasesig.Keys) ([]string, error) {
	listed, err := urReleaseVerifySums(ctx, settings, keys, func(ctx context.Context, name string, limit int64) ([]byte, bool, error) {
		data, err := urReleaseReadBounded(filepath.Join(directory, name), limit)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return data, err == nil, err
	})
	if err != nil {
		return nil, err
	}
	verified := []string{}
	for _, kind := range []string{"Ed25519", "ML-DSA-87"} {
		verified = append(verified, "SHA256SUMS: "+kind+" signature good")
	}
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		sum, err := urReleaseFileSum(filepath.Join(directory, name))
		if errors.Is(err, os.ErrNotExist) {
			verified = append(verified, name+": not here")
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("refused: %s: %w", name, err)
		}
		if sum != listed[name] {
			return nil, fmt.Errorf("refused: %s does not match its signed sum", name)
		}
		verified = append(verified, name+": good")
	}
	if commit := urReleaseVerifiedCommit(settings, directory, listed); commit != "" {
		verified = append(verified, "built from github.com/urnetwork/sidecar at "+commit)
	}
	return append(verified, "release verified"), nil
}

// The commit the release's statement in directory names, the bytes the signed sums list; empty where it is not here or
// names none.
func urReleaseVerifiedCommit(settings *urUpdateSettings, directory string, listed map[string]string) string {
	data, err := urReleaseReadBounded(filepath.Join(directory, urUpdateStatementName), settings.StatementByteCount)
	if err != nil || listed[urUpdateStatementName] != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return ""
	}
	statement, _, err := parseUrUpdateStatement(data)
	if err != nil {
		return ""
	}
	return statement.Commit
}

// A regular file's SHA-256 in hex.
func urReleaseFileSum(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func urReleaseReadBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if limit < int64(len(data)) {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}
