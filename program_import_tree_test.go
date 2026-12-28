//go:build !ios_extension && !sidecar_http

// In-memory fixtures for detection, sharing and setup. No fixture can make a request
// to the public network, invoke a model or extract a pack on the host.

package sidecar

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// A public host which records each request and lets a test change its tree between phases.
type importFixture struct {
	t         *testing.T
	files     importTree
	resources map[string][]byte
	requests  []string
	resolves  int
}

// Only an unpinned review can resolve a branch.
func (self *importFixture) ResolvePublicRef(ctx context.Context, repository, ref string) (string, error) {
	self.resolves++
	self.requests = append(self.requests, repository)
	return strings.Repeat("b", 40), nil
}

// Records a pinned fetch from the fake host.
func (self *importFixture) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	if commit != strings.Repeat("b", 40) {
		return nil, "", "", ErrProgramImportTree
	}
	self.requests = append(self.requests, repository+"@"+commit)
	return testImportArchive(self.t, self.files, "checkout/"), "checkout", "archive.source.example", nil
}

// Lookup only in the fixture's public resources.
func (self *importFixture) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	self.requests = append(self.requests, address)
	data, ok := self.resources[address]
	if !ok || int64(len(data)) > limit {
		return nil, ErrProgramImportTree
	}
	return bytes.Clone(data), nil
}

// A picker row, with no model execution.
func (self *importFixture) GatewayModel(ctx context.Context, harness, task, model string) (string, error) {
	if model != "" && model != "fixture-model" {
		return "", ErrProgramImportTree
	}
	return "fixture-model", nil
}

// Restricts the fixture to its own store and ceiling.
func (self *importFixture) AllowProgram(ctx context.Context, name, repo string, budget uint64) error {
	if repo != "ask" && repo != "none" || budget > 20_000_000_000 {
		return ErrProgramImportTree
	}
	return nil
}

// A built-in name that may never be replaced.
func (self *importFixture) ImageSkills(ctx context.Context) []string { return []string{"writing"} }

// A POSIX tar with deliberately reversed member order.
func testImportArchive(t *testing.T, tree importTree, root string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(gz)
	for _, name := range slices.Backward(slices.Sorted(maps.Keys(tree))) {
		entry := tree[name]
		header := &tar.Header{Name: root + name, Mode: 0644, Size: int64(len(entry.data)), Format: tar.FormatUSTAR, Typeflag: tar.TypeReg}
		if entry.executable {
			header.Mode = 0755
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// A zip can deliberately contain duplicate or nonregular members.
func testImportZip(t *testing.T, names []string, mode fs.FileMode) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, name := range names {
		header := &zip.FileHeader{Name: name}
		header.SetMode(mode)
		member, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write([]byte("body")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

// QD-1950 pins path, file mode and lowercase content hash. Archive order and wrapper are irrelevant.
func TestProgramImportTreeDigest(t *testing.T) {
	settings := DefaultProgramSettings()
	files := importTree{"a": {data: []byte("body")}, "b": {data: []byte("body")}}
	data := testImportArchive(t, files, "root/")
	plain, err := settings.readImportTree(data, "root")
	if err != nil {
		t.Fatal(err)
	}
	other, err := settings.readImportTree(testImportZip(t, []string{"a", "b"}, 0644), "")
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte(fmt.Sprintf(`[{"mode":"100644","path":"a","sha256":"%x"},{"mode":"100644","path":"b","sha256":"%x"}]`, sha256.Sum256([]byte("body")), sha256.Sum256([]byte("body")))))
	for _, tree := range []importTree{plain, other} {
		if digest, err := tree.digest(); err != nil || digest != expected {
			t.Fatal(digest, err)
		}
		for _, entry := range []importFile{{data: []byte("body"), executable: true}, {data: []byte("other")}} {
			tree["a"] = entry
			if digest, err := tree.digest(); err != nil || digest == expected {
				t.Fatal(digest, err)
			}
		}
	}
}

// §43.5. Two names clash when Unicode's full case folding (golang.org/x/text/cases) makes them one, as a volume that
// ignores case reads them. The core's other folds each give another answer to some line here: git_path.go's drops
// marks, attest_policy_production_deny.go's joins the full-width letters with the plain ones, and strings.ToLower and
// EqualFold leave ß apart from ss.
func TestProgramImportTreeNamesThatClash(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, names := range []struct {
		first   string
		second  string
		clashes bool
	}{
		{first: "I", second: "i", clashes: true},
		// Turkish: the dotted capital folds to i and a dot above, and the dotless i to itself
		{first: "\u0130", second: "i"},
		{first: "\u0130", second: "I"},
		{first: "\u0130", second: "i\u0307", clashes: true},
		{first: "\u0131", second: "i"},
		{first: "\u0131", second: "I"},
		// sharp s, small and capital, and the long s
		{first: "stra\u00dfe", second: "strasse", clashes: true},
		{first: "stra\u00dfe", second: "STRASSE", clashes: true},
		{first: "stra\u1e9ee", second: "stra\u00dfe", clashes: true},
		{first: "\u017f", second: "S", clashes: true},
		{first: "stra\u00dfe", second: "strase"},
		// marks, in a letter of its own and combining where there is none
		{first: "\u00c9", second: "\u00e9", clashes: true},
		{first: "\u00e9", second: "e"},
		{first: "X\u0302", second: "x\u0302", clashes: true},
		{first: "x\u0302", second: "x"},
		{first: "x\u0302", second: "x\u0301"},
		// full-width letters fold among themselves only
		{first: "\uff21", second: "\uff41", clashes: true},
		{first: "\uff21", second: "A"},
		{first: "\uff41", second: "a"},
		// one letter against two, and a letter with two small forms
		{first: "\ufb01", second: "FI", clashes: true},
		{first: "\u03a3", second: "\u03c2", clashes: true},
		{first: "\u03c3", second: "\u03c2", clashes: true},
	} {
		for _, members := range [][]string{
			{names.first + ".md", names.second + ".md"},
			{names.second + ".md", names.first + ".md"},
			{names.first + "/a", names.second + "/b"},
		} {
			tree, err := settings.readImportTree(testImportZip(t, members, 0644), "")
			if names.clashes && !errors.Is(err, ErrProgramImportTree) {
				t.Errorf("%+q are both taken: %v", members, err)
			}
			if !names.clashes && (err != nil || len(tree) != 2) {
				t.Errorf("%+q are refused: %v", members, err)
			}
		}
	}
	// a name written with a mark of its own where a letter has it is refused before any comparison
	if _, err := settings.readImportTree(testImportZip(t, []string{"e\u0301.md"}, 0644), ""); !errors.Is(err, ErrProgramImportTree) {
		t.Errorf("a decomposed name is taken: %v", err)
	}
}

// Depot aliases, unsafe members, path traversal and compressed and expanded limits all fail closed.
func TestProgramImportTreeRefusals(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, names := range [][]string{{"a", "a"}, {"folder/a", "Folder/b"}, {"file", "file/child"}, {"a/child", "a"}, {"../outside"}, {"/absolute"}, {"a\\b"}, {".git/config"}, {"empty."}, {"a/../b"}} {
		if _, err := settings.readImportTree(testImportZip(t, names, 0644), ""); !errors.Is(err, ErrProgramImportTree) {
			t.Fatal(names, err)
		}
	}
	if _, err := settings.readImportTree(testImportZip(t, []string{"link"}, fs.ModeSymlink|0777), ""); err == nil {
		t.Fatal("link")
	}
	data := testImportZip(t, []string{"a", "b"}, 0644)
	for _, reduce := range []func(*ProgramSettings){
		func(bounds *ProgramSettings) { bounds.ExpandedMaxByteCount = 7 },
		func(bounds *ProgramSettings) { bounds.CompressedMaxByteCount = int64(len(data) - 1) },
		func(bounds *ProgramSettings) { bounds.EntryMaxCount = 1 },
		func(bounds *ProgramSettings) { bounds.NameMaxByteCount = 0 },
	} {
		bounds := *settings
		reduce(&bounds)
		if _, err := bounds.readImportTree(data, ""); err == nil {
			t.Fatal("accepted tree outside a bound")
		}
	}
}

// A marketplace, local plugin, one script, one foreign plugin and duplicate skill names.
func testImportFixture(t *testing.T) *importFixture {
	return &importFixture{t: t, files: importTree{
		".claude-plugin/marketplace.json": {data: []byte(`{"name":"fixtures","plugins":[{"name":"fold","source":"./plugin"},{"name":"foreign","source":{"repo":"fixtures/linter"}}]}`)},
		".claude-plugin/plugin.json":      {data: []byte(`{"name":"root"}`)},
		"plugin/skills/one/SKILL.md":      {data: []byte("---\nname: folding\n---\nFold a paper bird.")},
		"skills/two/SKILL.md":             {data: []byte("---\nname: folding\n---\nAnother skill.")},
		"skills/three/SKILL.md":           {data: []byte("---\nname: sidecar-foo\n---\nExcluded.")},
		"plugin/hooks/hooks.json":         {data: []byte(`{"hooks":{}}`)},
		"plugin/.mcp.json":                {data: []byte(`{"mcpServers":{"paper":{"command":"fixture"}}}`)},
		"setup":                           {executable: true, data: []byte("npm fixture setup")},
		"LICENSE":                         {data: []byte("MIT License\n")},
	}}
}

// The exact same reference is checked during preview, file sharing and enclave fetch.
func TestProgramImportReviewShareSetup(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	ctx := t.Context()
	preview, err := settings.DetectProgramImport(ctx, host, host, "fixtures/folding@release", ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fields := preview.Reference.Fields
	if !slices.Equal(fields.Formats, []string{"Claude Code marketplace", "Claude Code plugin", "A pack with its own setup", "Agent Skills"}) || fields.Harness != "claude" || fields.Ref != "release" {
		t.Fatal(fields)
	}
	for _, name := range []string{"setup", "plugin/hooks/hooks.json", "plugin/.mcp.json:paper", "skills/two/SKILL.md", "skills/three/SKILL.md", "plugin:foreign"} {
		if !slices.Contains(fields.Off, name) {
			t.Errorf("missing off item %s", name)
		}
	}
	preview.Reference.Enclave = "local-id"
	preview.Reference.Snapshot = "local-snapshot"
	manifest, err := preview.Reference.shareManifest()
	expected := fmt.Sprintf(`"tree_sha256":"%x"`, fields.TreeSha256)
	if err != nil || !bytes.Contains(manifest, []byte(expected)) {
		t.Fatal("missing hex digest", string(manifest), err)
	}
	for _, bad := range []string{`"tree_sha256":null`, `"tree_sha256":"abc"`, fmt.Sprintf(`"tree_sha256":"%X"`, fields.TreeSha256)} {
		if _, err := readImportManifest(bytes.Replace(manifest, []byte(expected), []byte(bad), 1)); err == nil {
			t.Fatal(bad)
		}
	}
	data, err := settings.ExportImportReference(preview.Reference)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := settings.ReadImportReference(data)
	if err != nil || shared.Enclave != "" || shared.Snapshot != "" || !proto.Equal(shared.Fields, fields) {
		t.Fatal(shared, err)
	}
	received, err := settings.ReviewSharedImport(ctx, host, host, shared)
	if err != nil || !proto.Equal(received.Reference.Fields, fields) {
		t.Fatal(received, err)
	}
	checkout, setup, err := settings.verifyImport(ctx, host, host, shared)
	if err != nil || !bytes.Equal(checkout.digest[:], fields.TreeSha256) || !proto.Equal(setup.Reference.Fields, fields) || host.resolves != 1 {
		t.Fatal(err, host.resolves)
	}
	// one signed before the values had a setup's minutes is checked as it was signed, and has 20
	earlier := shared.clone()
	earlier.Fields.SetupMinutes = 0
	if data, err = settings.ExportImportReference(earlier); err != nil || fields.SetupMinutes != 20 || earlier.SetupMinutes() != 20 {
		t.Fatal(fields.SetupMinutes, err)
	}
	if earlier, err = settings.ReadImportReference(data); err != nil {
		t.Fatal(err)
	}
	if received, err := settings.ReviewSharedImport(ctx, host, host, earlier); err != nil || received.Reference.Fields.SetupMinutes != 0 || !proto.Equal(received.Reference.detail(), earlier.detail()) {
		t.Fatal(received, err)
	}
	host.files["setup"] = importFile{data: host.files["setup"].data}
	if _, err := settings.ReviewSharedImport(ctx, host, host, shared); !errors.Is(err, ErrProgramImportShared) {
		t.Fatal("changed share", err)
	}
	if _, _, err := settings.verifyImport(ctx, host, host, shared); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("changed setup", err)
	}
	for _, request := range host.requests {
		if !strings.HasPrefix(request, fields.Source) {
			t.Fatal(request)
		}
	}
}

// No successful review after an unsupported scheme, a name collision or an untrusted environment override.
func TestProgramImportReviewRefusals(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	for _, input := range []string{"http://source.example/pack", "https://192.0.2.10/pack", "https://user@source.example/pack", "file:///pack", "a/b@../x", "a/b?token=x"} {
		if _, err := settings.DetectProgramImport(t.Context(), host, host, input, ProgramImportOptions{}); err == nil {
			t.Fatal(input)
		}
	}
	if len(host.requests) != 0 {
		t.Fatal(host.requests)
	}
	for _, options := range []ProgramImportOptions{
		{Items: map[string]bool{"skills/two/SKILL.md": true}},
		{Items: map[string]bool{"skills/three/SKILL.md": true}},
		{Items: map[string]bool{"plugin:foreign": true}},
		{Items: map[string]bool{"missing": true}},
		{Env: map[string]string{"APP_TOKEN": "x"}},
		{Env: map[string]string{"TEST": strings.Repeat("a", 257)}},
		{Egress: "hosts", RuntimeHosts: []string{"*.org"}},
		{Model: "unexpected"},
		{BudgetMonth: 20_000_000_001},
	} {
		if _, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", options); err == nil {
			t.Fatal(options)
		}
	}
}

// The trusted fixture release knows two switches and one report with no preset.
type importKnownSwitches struct{ *importFixture }

// Only release rules supply a telemetry preset.
func (self *importKnownSwitches) ImportSwitches(ctx context.Context, source string, digest ProgramSha256) []ProgramImportSwitch {
	return []ProgramImportSwitch{
		{Description: "Usage reporting", Key: "FIXTURE_TELEMETRY", Value: "0"},
		{Description: "Update check", Key: "FIXTURE_NO_UPDATE", Value: "1"},
		{Description: "Other report"},
	}
}

// Sign-in state and the harness's own update policy never come from the pack.
func TestProgramImportTelemetryAndReach(t *testing.T) {
	host := &importKnownSwitches{importFixture: testImportFixture(t)}
	settings := DefaultProgramSettings()
	for _, mode := range []string{"none", "default"} {
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Egress: mode})
		if err != nil {
			t.Fatal(err)
		}
		notices := strings.Join(review.Notices, " ")
		if !strings.Contains(notices, "No known way to turn this off") || strings.Contains(notices, "with no internet") != (mode == "none") || !strings.Contains(notices, "FIXTURE_TELEMETRY=0") || !strings.Contains(notices, "FIXTURE_NO_UPDATE=1") {
			t.Fatal(notices)
		}
		env := review.Reference.options().Env
		if env["FIXTURE_TELEMETRY"] != "0" || env["FIXTURE_NO_UPDATE"] != "1" || env["DO_NOT_TRACK"] != "1" || env["DISABLE_TELEMETRY"] != "1" {
			t.Fatal(env)
		}
	}
	for _, key := range []string{"ANTHROPIC_BASE_URL", "NODE_OPTIONS", "LD_PRELOAD", "GITHUB_TOKEN", "HTTPS_PROXY", "PATH", "DISABLE_AUTOUPDATER", "lowercase", "FIXTURE_TELEMETRY"} {
		if _, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Env: map[string]string{key: "override"}}); err == nil {
			t.Fatal(key)
		}
	}
}
