//go:build !ios_extension && !sidecar_http

// The program that a link's skill runs in: Claude Code or Codex, as its publisher builds it for Linux (43.19). No image
// of ours carries it. A room fetches it once its own setup phase is over, and nothing of the package is unpacked before
// all of it has this release's digest. A release that moves to another version changes a row here.
package sidecar

import (
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"math"
	"net/url"
)

// One published package. Its address, its size and its digest are this release's, never an answer from the registry.
type programImportHarness struct {
	// the harness as `ur install` names it
	name    string
	title   string
	version string
	// the package's own address, a gzipped tar
	address string
	// the package's SHA-512 as the registry writes one, in base64
	integrity string
	byteCount int64
	// the folder of the package that is laid down, and the program in it, named as the gateway knows it
	// (GatewaySettings.HarnessProcessNames)
	folder  string
	program string
}

// Both are the build for x86-64, which every room is.
var programImportHarnesses = []*programImportHarness{
	{
		name: "claude", title: "Claude Code", version: "2.1.358",
		address:   "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.358.tgz",
		integrity: "hJzq7K+oWwLZAe6VlpCAvk2WE3ZQKybzSveBE3a+9VD5ICQHkoc+J5wu1aiabJuTafMImHES9i9CQYI6LfF1KA==",
		byteCount: 165_747_343, folder: "package", program: "claude",
	},
	{
		name: "codex", title: "Codex", version: "0.180.0",
		address:   "https://registry.npmjs.org/@openai/codex/-/codex-0.180.0-linux-x64.tgz",
		integrity: "J4NDVus5omTCK+onN+a8KFUcXmP2ddc3FB/FPikrGQfIU5eJyMZ/5gu5bvp49+9pbbvx2YwO6VDMqmT+arcyQg==",
		byteCount: 163_489_578, folder: "package/vendor/x86_64-unknown-linux-musl", program: "bin/codex",
	},
}

// The release's row for the harness, nil where a room can't run it.
func programImportHarnessNamed(name string) *programImportHarness {
	for _, harness := range programImportHarnesses {
		if harness.name == name {
			return harness
		}
	}
	return nil
}

// What a device and a room compare: a room of another release might fetch another version than the review named.
func (self *programImportHarness) pin() string {
	return self.name + "@" + self.version + " " + self.integrity
}

func (self *programImportHarness) sha512() ([sha512.Size]byte, error) {
	digest := [sha512.Size]byte{}
	raw, err := base64.StdEncoding.DecodeString(self.integrity)
	if err != nil || len(raw) != len(digest) {
		return digest, ErrProgramImportTree
	}
	copy(digest[:], raw)
	return digest, nil
}

// The review's line: what is downloaded beside the pack, from where, and how much.
func (self *programImportHarness) notice() string {
	host := ""
	if address, err := url.Parse(self.address); err == nil {
		host = address.Host
	}
	return fmt.Sprintf("Setup downloads %s %s from %s, %.0f MB.", self.title, self.version, host, math.Ceil(float64(self.byteCount)/1e6))
}
