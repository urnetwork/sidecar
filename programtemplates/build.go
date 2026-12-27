//go:build ignore

// Run from the sidecar root to prepare the archives and their digest list for release signing.
// It reads only the versioned sources here and never installs or executes a tool.

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// One release entry. SHA-256 covers every byte including archive metadata.
type entry struct {
	Id      string `json:"id"`
	Version string `json:"version"`
	Sha256  string `json:"sha256"`
}

// Refuses to publish an incomplete set.
func check(err error) {
	if err != nil {
		panic(err)
	}
}

// Source documents contain only text, integer counts and flags. Go's encoder sorts object keys.
func encode(value any) []byte {
	var buf bytes.Buffer
	writer := json.NewEncoder(&buf)
	writer.SetEscapeHTML(false)
	check(writer.Encode(value))
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// Refuses to cut a version that names a tool whose licence or terms the release left out (refused-tools.json), or one
// with no recorded licence. The release reader checks the archives again.
func checkLicences(id string, template map[string]any) {
	data, err := os.ReadFile(filepath.Join("programtemplates", "refused-tools.json"))
	check(err)
	var refused []struct{ Tool, Why string }
	check(json.Unmarshal(data, &refused))
	for _, raw := range template["checks"].([]any) {
		row := raw.(map[string]any)
		if licence, _ := row["licence"].(string); licence == "" {
			panic(fmt.Sprintf("%s: %s has no recorded licence", id, row["tool"]))
		}
		words := []string{row["tool"].(string)}
		commands := []any{row["command"]}
		if setup, ok := row["setup"].([]any); ok {
			commands = append(commands, setup...)
		}
		for _, command := range commands {
			for _, word := range command.([]any) {
				tool, _, _ := strings.Cut(filepath.Base(word.(string)), "@")
				words = append(words, tool)
			}
		}
		for _, tool := range refused {
			if slices.ContainsFunc(words, func(word string) bool { return strings.EqualFold(word, tool.Tool) }) {
				panic(fmt.Sprintf("%s: %s can't be in a template: %s", id, tool.Tool, tool.Why))
			}
		}
	}
}

// Packs one source with a fixed order and timestamp for reproducible builds.
func pack(id string) entry {
	data, err := os.ReadFile(filepath.Join("programtemplates", id+".json"))
	check(err)
	var manifest map[string]any
	check(json.Unmarshal(data, &manifest))
	template := manifest["template"].(map[string]any)
	if template["id"] != id {
		panic("template id mismatch")
	}
	checkLicences(id, template)
	files := map[string][]byte{}
	for _, raw := range template["install"].([]any) {
		file := raw.(map[string]any)
		files["install/"+file["path"].(string)] = []byte(file["content"].(string))
		delete(file, "content")
	}
	if _, ok := files["install/manifest.json"]; ok {
		panic(id + ": install/manifest.json is the tool pins'")
	}
	// The verified checksum of each tool's release artifact, recorded as the version is cut (§41.21). A version without
	// them installs nowhere, and its preview names the tools that miss theirs.
	if tools, ok := template["tools"].([]any); ok && len(tools) != 0 {
		files["install/manifest.json"] = encode(tools)
	}
	delete(template, "tools")
	names := []string{"fixer"}
	if id == "evals" {
		names = append(names, "runner")
	}
	files["graph.json"] = encode(map[string]any{"nodes": names, "edges": []any{}})
	for _, name := range names {
		files["agents/"+name+".json"] = encode(map[string]any{"model": "picker", "profile": "enclave", "role": name, "tools": []string{"read", "write", "bash"}})
		files["agents/"+name+".md"] = []byte(fmt.Sprintf("Goal\n%s\nWhy\n%s\nDone\n%s\nChecks\n%s\n", template["goal"], template["why"], template["done"], manifest["checks"]))
	}
	delete(manifest, "checks")
	digest := map[string]string{}
	paths := []string{}
	for path, data := range files {
		digest[path] = fmt.Sprintf("%x", sha256.Sum256(data))
		paths = append(paths, path)
	}
	slices.Sort(paths)
	manifest["files"] = digest
	files["agentx.json"] = encode(manifest)
	var compressed bytes.Buffer
	zipped := gzip.NewWriter(&compressed)
	writer := tar.NewWriter(zipped)
	for _, path := range append([]string{"agentx.json"}, paths...) {
		data := files[path]
		check(writer.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}))
		_, err = writer.Write(data)
		check(err)
	}
	check(writer.Close())
	check(zipped.Close())
	check(os.WriteFile(filepath.Join("programtemplates", id+".agentx"), compressed.Bytes(), 0644))
	return entry{Id: id, Version: template["version"].(string), Sha256: fmt.Sprintf("%x", sha256.Sum256(compressed.Bytes()))}
}

// The release's display order.
func main() {
	var entries []entry
	for _, id := range strings.Fields("guardrails ci-gate mutation properties dead-code evals") {
		entries = append(entries, pack(id))
	}
	check(os.WriteFile("programtemplates/manifest.json", append(encode(entries), '\n'), 0644))
}
