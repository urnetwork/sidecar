//go:build !ios_extension && !sidecar_http

// The program that an import runs in: Claude Code or Codex, as its publisher builds it for Linux (DESIGN-COMPUTE §43.9,
// §43.19). No image of ours carries it. The person's device names the package its review named, and the import's room
// fetches that one before anything of the pack runs (program_import_room_package.go). A release that moves to another
// version changes a row here.
package sidecar

import (
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"path"
	"strings"
)

// The one host a package comes from.
const programImportPackageHost = "registry.npmjs.org"

// One published package. Its address, its size and its digest are this release's, never an answer from the registry.
type programImportPackage struct {
	// The harness as `ur install` names it.
	Harness string `json:"harness"`
	Version string `json:"version"`
	// The package's own address, a gzipped tar.
	Address string `json:"address"`
	// Its SHA-512 as the registry writes one, in base64.
	Integrity string `json:"integrity"`
	ByteCount int64  `json:"byte_count"`
	// The folder of the package that is laid down, and the program in it, named as the gateway knows it
	// (GatewaySettings.HarnessProcessNames).
	Folder  string `json:"folder"`
	Program string `json:"program"`
}

// Both are the build for x86-64, which every room is.
var programImportPackages = []*programImportPackage{
	{
		Harness: "claude", Version: "2.1.358",
		Address:   "https://" + programImportPackageHost + "/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.358.tgz",
		Integrity: "hJzq7K+oWwLZAe6VlpCAvk2WE3ZQKybzSveBE3a+9VD5ICQHkoc+J5wu1aiabJuTafMImHES9i9CQYI6LfF1KA==",
		ByteCount: 165_747_343, Folder: "package", Program: "claude",
	},
	{
		Harness: "codex", Version: "0.180.0",
		Address:   "https://" + programImportPackageHost + "/@openai/codex/-/codex-0.180.0-linux-x64.tgz",
		Integrity: "J4NDVus5omTCK+onN+a8KFUcXmP2ddc3FB/FPikrGQfIU5eJyMZ/5gu5bvp49+9pbbvx2YwO6VDMqmT+arcyQg==",
		ByteCount: 163_489_578, Folder: "package/vendor/x86_64-unknown-linux-musl", Program: "bin/codex",
	},
}

// The release's row for harness, nil where no import runs in it yet.
func programImportPackageOf(harness string) *programImportPackage {
	for _, row := range programImportPackages {
		if row.Harness == harness {
			return row
		}
	}
	return nil
}

// Whether a room may fetch it: a package of the one host, whose digest is whole, that ends as a program of the harness's
// own name. The row comes from the person's device, so nothing in it may lead elsewhere.
func (self *programImportPackage) valid(limit int64) bool {
	if self == nil || importHarnessCheck(self.Harness) != nil || self.Version == "" || self.ByteCount <= 0 || limit < self.ByteCount {
		return false
	}
	address, err := url.Parse(self.Address)
	if err != nil || address.Scheme != "https" || address.Host != programImportPackageHost || address.User != nil || address.RawQuery != "" ||
		address.Fragment != "" || address.String() != self.Address || !strings.HasSuffix(address.Path, ".tgz") {
		return false
	}
	if _, err := self.sha512(); err != nil {
		return false
	}
	return fs.ValidPath(self.Folder) && self.Folder != "." && fs.ValidPath(self.Program) && path.Base(self.Program) == self.Harness
}

// The digest its bytes must have.
func (self *programImportPackage) sha512() ([sha512.Size]byte, error) {
	digest := [sha512.Size]byte{}
	raw, err := base64.StdEncoding.DecodeString(self.Integrity)
	if err != nil || len(raw) != len(digest) {
		return digest, ErrProgramImportTree
	}
	copy(digest[:], raw)
	return digest, nil
}

// What it is, where it comes from and how much it is, as the review and the setup's log say it.
func (self *programImportPackage) label() string {
	return fmt.Sprintf("%s %s from %s, %.0f MB", programImportHarnessNames[self.Harness], self.Version, programImportPackageHost, math.Ceil(float64(self.ByteCount)/1e6))
}

// The review's line: what setup downloads beside the pack.
func (self *programImportPackage) notice() string { return "Setup downloads " + self.label() + "." }
