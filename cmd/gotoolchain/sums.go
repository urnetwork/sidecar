// The hashes the release build holds its input and output to (toolchain.sum). Each line is a name and a hash: the source
// tree of the pinned Go release, the copy made from it, the library's changed files, and the finished files. A build
// whose sources match and whose output doesn't is not reproducible, and fails.

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
)

// Go's own h1 hash of a set of files, as go.sum has it (golang.org/x/mod/sumdb/dirhash): the hash of the sorted list of
// their hashes and names.
func hashFiles(names []string, read func(name string) ([]byte, error)) (string, error) {
	names = slices.Clone(names)
	slices.Sort(names)
	list := sha256.New()
	for _, name := range names {
		if strings.Contains(name, "\n") {
			return "", fmt.Errorf("a file name with a line break: %q", name)
		}
		content, err := read(name)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(content)
		fmt.Fprintf(list, "%x  %s\n", sum[:], name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(list.Sum(nil)), nil
}

func hashTree(files map[string][]byte) (string, error) {
	return hashFiles(slices.Collect(maps.Keys(files)), func(name string) ([]byte, error) { return files[name], nil })
}

// The hash of the release's whole source tree, tests included, however that Go was installed.
func hashSource(source fs.FS) (string, error) {
	names := []string{}
	err := fs.WalkDir(source, ".", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			names = append(names, name)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return hashFiles(names, func(name string) ([]byte, error) { return fs.ReadFile(source, name) })
}

func hashBytes(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// The lines of toolchain.sum by name.
func readSums(files fs.FS) (map[string]string, error) {
	content, err := fs.ReadFile(files, sumsFile)
	if err != nil {
		return nil, err
	}
	nameHashes := map[string]string{}
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, hash, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("%s: expected a name and a hash: %q", sumsFile, line)
		}
		nameHashes[name] = hash
	}
	return nameHashes, nil
}

func writeSums(filePath string, nameHashes map[string]string) error {
	text := strings.Builder{}
	text.WriteString("# Written by `go run ./cmd/gotoolchain sum -out cmd/gotoolchain/toolchain.sum`; see sums.go. Reviewed with every new Go release.\n")
	for _, name := range slices.Sorted(maps.Keys(nameHashes)) {
		fmt.Fprintf(&text, "%s %s\n", name, nameHashes[name])
	}
	return os.WriteFile(filePath, []byte(text.String()), 0o644)
}
