//go:build !ios_extension && !sidecar_http

// The only extra first-run changes covered by the install tap are additive
// lockfile entries. Unknown syntax or any edited existing pin parks the branch.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
)

// Only packages resolved directly under this registry qualify for automatic additions.
const templateNpmRegistry = "https://registry.npmjs.org/"

// Every known name and version in the base stays byte-for-byte pinned.
func templateLockAddsOnly(name, before, after string) bool {
	switch name {
	case "go.sum":
		old, ok := templateGoSums(before)
		if !ok {
			return false
		}
		updated, ok := templateGoSums(after)
		if !ok || len(updated) <= len(old) {
			return false
		}
		for key, digest := range old {
			if updated[key] != digest {
				return false
			}
		}
		return true
	case "package-lock.json":
		base, old, ok := templateNpmLock(before)
		if !ok {
			return false
		}
		current, updated, ok := templateNpmLock(after)
		if !ok || !maps.EqualFunc(base, current, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }) || len(updated) <= len(old) {
			return false
		}
		for key, pin := range old {
			if !bytes.Equal(updated[key], pin) {
				return false
			}
		}
		for key, pin := range updated {
			if _, known := old[key]; known {
				continue
			}
			var item struct {
				Version          string `json:"version"`
				Resolved         string `json:"resolved"`
				Integrity        string `json:"integrity"`
				Link             bool   `json:"link"`
				HasInstallScript bool   `json:"hasInstallScript"`
			}
			if !strings.HasPrefix(key, "node_modules/") || !templatePath(key) || json.Unmarshal(pin, &item) != nil || item.Version == "" || item.Link || item.HasInstallScript || !strings.HasPrefix(item.Resolved, templateNpmRegistry) {
				return false
			}
			integrity, ok := strings.CutPrefix(item.Integrity, "sha512-")
			digest, err := base64.StdEncoding.Strict().DecodeString(integrity)
			if !ok || err != nil || len(digest) != sha512.Size {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// Go permits new entries between existing lines. A repeated key cannot replace a checksum.
func templateGoSums(text string) (map[string]string, bool) {
	entries := map[string]string{}
	for line := range strings.Lines(text) {
		parts := strings.Split(strings.TrimSuffix(line, "\n"), " ")
		if len(parts) != 3 || !templatePath(parts[0]) || !strings.HasPrefix(parts[1], "v") || strings.ContainsAny(strings.TrimSuffix(parts[1], "/go.mod"), "/\\\t\r") {
			return nil, false
		}
		key := parts[0] + " " + parts[1]
		digest, ok := strings.CutPrefix(parts[2], "h1:")
		decoded, err := base64.StdEncoding.Strict().DecodeString(digest)
		if !ok || err != nil || len(decoded) != sha256.Size || entries[key] != "" {
			return nil, false
		}
		entries[key] = parts[2]
	}
	return entries, len(entries) > 0
}

// Canonicalize first so duplicate properties cannot disguise changes to old entries.
func templateNpmLock(content string) (map[string]json.RawMessage, map[string]json.RawMessage, bool) {
	raw, err := CanonicalJson([]byte(content))
	var root, packages map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &root) != nil || string(root["lockfileVersion"]) != "3" || json.Unmarshal(root["packages"], &packages) != nil || len(packages) == 0 {
		return nil, nil, false
	}
	delete(root, "packages")
	return root, packages, true
}
