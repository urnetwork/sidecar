//go:build !ios_extension && !sidecar_http && !js

// The formats a review finds and what each harness takes of them, a git
// host's own archives, and a review on a device that can run no import.
package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A tree of text files, executable where a program would be: under bin/, and the setup script.
func testImportText(files map[string]string) importTree {
	tree := importTree{}
	for name, text := range files {
		tree[name] = importFile{data: []byte(text), executable: strings.HasPrefix(name, "bin/") || name == "setup"}
	}
	return tree
}

// The least SKILL.md that reads as a skill.
func testImportSkill(name string) string {
	return "---\nname: " + name + "\n---\nFold a paper bird."
}

// Every row of the format table, alone and together: its name, its place in the order and the harness it picks.
func TestProgramImportFormats(t *testing.T) {
	const (
		clock = `{"mcpServers":{"clock":{"command":"clock"}}}`
		agent = `{"$schema":"` + importAgentPluginsSchema + `plugin-1.0.0.json","name":"whole"}`
	)
	for name, test := range map[string]struct {
		files   map[string]string
		formats []string
		harness string
	}{
		"agent plugins": {
			files:   map[string]string{"plugin.json": agent, "skills/one/SKILL.md": testImportSkill("one"), "mcp.json": clock},
			formats: []string{importFormatAgentPlugins, importFormatSkills, importFormatServers}, harness: "codex",
		},
		"another tool's plugin.json": {
			files:   map[string]string{"plugin.json": `{"name":"viewer"}`, "skills/one/SKILL.md": testImportSkill("one")},
			formats: []string{importFormatSkills}, harness: "codex",
		},
		"a plugin.json that isn't JSON": {
			files:   map[string]string{"plugin.json": `// viewer`, "CLAUDE.md": "Read."},
			formats: []string{importFormatContext}, harness: "claude",
		},
		"marketplace at the root": {
			files: map[string]string{".claude-plugin/marketplace.json": `{"name":"market","plugins":[{"name":"whole","source":"./"}]}`,
				".claude-plugin/plugin.json": `{"name":"whole"}`, "skills/one/SKILL.md": testImportSkill("one")},
			formats: []string{importFormatClaudeMarketplace, importFormatClaudePlugin, importFormatSkills}, harness: "claude",
		},
		"codex plugin": {
			files:   map[string]string{".codex-plugin/plugin.json": `{"name":"whole"}`},
			formats: []string{importFormatCodex}, harness: "codex",
		},
		"codex marketplace": {
			files: map[string]string{".agents/plugins/marketplace.json": `{"name":"market","plugins":[{"name":"part","source":{"source":"local","path":"./plugins/part"}}]}`,
				"plugins/part/skills/one/SKILL.md": testImportSkill("one")},
			formats: []string{importFormatCodex, importFormatSkills}, harness: "codex",
		},
		"a skill Codex describes": {
			files:   map[string]string{"SKILL.md": testImportSkill("one"), "agents/openai.yaml": "interface:\n"},
			formats: []string{importFormatCodex, importFormatSkills}, harness: "codex",
		},
		"gemini extension": {
			files:   map[string]string{"gemini-extension.json": `{"name":"whole","mcpServers":{"clock":{"command":"clock"}}}`, "GEMINI.md": "Read."},
			formats: []string{importFormatGemini}, harness: "codex",
		},
		"own setup": {
			files:   map[string]string{"setup": "# for Claude Code"},
			formats: []string{importFormatSetup}, harness: "claude",
		},
		"servers alone": {
			files:   map[string]string{".mcp.json": clock},
			formats: []string{importFormatServers}, harness: "codex",
		},
		"another vendor's copy": {
			files: map[string]string{".cursor-plugin/marketplace.json": `{"name":"market","plugins":[{"name":"part","source":"./part"}]}`,
				"part/.mcp.json": clock, "part/skills/one/SKILL.md": testImportSkill("one"), "part/hooks/hooks.json": `{"hooks":{}}`},
			formats: []string{importFormatSkills, importFormatServers}, harness: "codex",
		},
		"AGENTS.md alone": {files: map[string]string{"AGENTS.md": "Read."}, formats: []string{importFormatContext}, harness: "codex"},
		"GEMINI.md alone": {files: map[string]string{"GEMINI.md": "Read."}, formats: []string{importFormatContext}, harness: "codex"},
		"two context files": {
			files:   map[string]string{"AGENTS.md": "Read.", "CLAUDE.md": "Read."},
			formats: []string{importFormatContext}, harness: "claude",
		},
	} {
		test.files["LICENSE"] = "MIT License\n"
		host := &importFixture{t: t, files: testImportText(test.files)}
		review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fields := review.Reference.Fields; !slices.Equal(fields.Formats, test.formats) || fields.Harness != test.harness {
			t.Fatalf("%s: read as %q on %s", name, fields.Formats, fields.Harness)
		}
		if name == "another vendor's copy" && slices.ContainsFunc(review.Items, func(item ProgramImportItem) bool { return item.Kind != "skill" && item.Kind != "server" }) {
			t.Fatalf("%s: %+v", name, review.Items)
		}
	}
	host := &importFixture{t: t, files: testImportText(map[string]string{"README.md": "A library."})}
	if _, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{}); !errors.Is(err, ErrProgramImportUnrecognized) {
		t.Fatal(err)
	}
}

// What a harness that isn't a format's own takes: an item it can't load is off, says why and can't be turned on.
func TestProgramImportFormatsByHarness(t *testing.T) {
	files := testImportText(map[string]string{
		"LICENSE":                         "MIT License\n",
		".claude-plugin/marketplace.json": `{"name":"market","plugins":[{"name":"whole","source":"./"}]}`,
		".codex-plugin/plugin.json":       `{"name":"whole"}`,
		"skills/one/SKILL.md":             testImportSkill("one"),
		"commands/greet.md":               "Say hello.",
		"commands/greet.toml":             `prompt = "Say hello."`,
		"hooks/hooks.json":                `{"hooks":{}}`,
	})
	item := func(review *ProgramPackReview, path string) ProgramImportItem {
		t.Helper()
		at := slices.IndexFunc(review.Items, func(item ProgramImportItem) bool { return item.Path == path })
		if at < 0 {
			t.Fatalf("no %s in %+v", path, review.Items)
		}
		return review.Items[at]
	}
	for harness, test := range map[string]struct{ takes, drops string }{
		"claude": {takes: "plugin:whole", drops: ".codex-plugin/plugin.json"},
		"codex":  {takes: ".codex-plugin/plugin.json", drops: "plugin:whole"},
	} {
		host := &importFixture{t: t, files: files}
		review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{Harness: harness})
		if err != nil {
			t.Fatal(err)
		}
		if takes := item(review, test.takes); !takes.Enabled || takes.Blocked {
			t.Fatalf("%s: %+v", harness, takes)
		}
		for _, path := range []string{test.drops, "commands/greet.toml"} {
			if drops := item(review, path); drops.Enabled || !drops.Blocked || drops.Reason == "" {
				t.Fatalf("%s: %+v", harness, drops)
			}
			if _, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole",
				ProgramImportOptions{Harness: harness, Items: map[string]bool{path: true}}); err == nil {
				t.Fatalf("%s turned on %s", harness, path)
			}
		}
		if hooks := item(review, "hooks/hooks.json"); hooks.Enabled || hooks.Blocked {
			t.Fatalf("%s: the pack's own hooks %+v", harness, hooks)
		}
		notice := "Claude Code on fixture-model: not supported by Anthropic; sidecar tests it each release."
		if slices.Contains(review.Notices, notice) != (harness == "claude") {
			t.Fatal(harness, review.Notices)
		}
	}

	// a Gemini CLI extension's own hooks and policies run nowhere else, and its context file is placed
	host := &importFixture{t: t, files: testImportText(map[string]string{
		"LICENSE": "MIT License\n", "gemini-extension.json": `{"name":"whole","contextFileName":["GEMINI.md","docs/more.md"],"mcpServers":{"clock":{"command":"clock"}}}`,
		"GEMINI.md": "Read.", "docs/more.md": "Read more.", "hooks/hooks.json": `{"hooks":{}}`, "policies/ask.toml": "[[rule]]",
	})}
	review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{Items: map[string]bool{"gemini-extension.json:clock": true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"GEMINI.md", "docs/more.md", "gemini-extension.json:clock"} {
		if placed := item(review, path); !placed.Enabled {
			t.Fatalf("%+v", placed)
		}
	}
	for _, path := range []string{"hooks/hooks.json", "policies/ask.toml"} {
		if off := item(review, path); off.Enabled || !off.Blocked || off.Reason == "" {
			t.Fatalf("%+v", off)
		}
	}

	// one context file for a harness, its own where the tree has it
	host = &importFixture{t: t, files: testImportText(map[string]string{"LICENSE": "MIT License\n", "AGENTS.md": "Read.", "CLAUDE.md": "Read."})}
	for harness, own := range map[string]string{"claude": "CLAUDE.md", "codex": "AGENTS.md"} {
		review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{Harness: harness})
		if err != nil || !slices.Equal(review.Reference.Fields.On, []string{own}) {
			t.Fatal(harness, review, err)
		}
	}
	if _, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{Items: map[string]bool{"AGENTS.md": true}}); err == nil {
		t.Fatal("placed two context files")
	}
}

// A git host's tarball starts with git archive's note of its commit. No other global header is read.
func TestProgramImportGitArchive(t *testing.T) {
	commit := strings.Repeat("b", 40)
	note := &tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": commit}, Format: tar.FormatPAX}
	file := &tar.Header{Typeflag: tar.TypeReg, Name: "whole-" + commit + "/AGENTS.md", Mode: 0644, Size: 5, Format: tar.FormatUSTAR}
	read := func(headers ...*tar.Header) (importTree, error) {
		t.Helper()
		var data bytes.Buffer
		zipped := gzip.NewWriter(&data)
		archive := tar.NewWriter(zipped)
		for _, header := range headers {
			if err := archive.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(archive, strings.Repeat("a", int(header.Size))); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(archive.Close(), zipped.Close()); err != nil {
			t.Fatal(err)
		}
		return DefaultProgramSettings().readImportTree(data.Bytes(), "whole-"+commit)
	}
	tree, err := read(note, file)
	if err != nil || len(tree) != 1 || string(tree["AGENTS.md"].data) != "aaaaa" {
		t.Fatal(tree, err)
	}
	other := func(records map[string]string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: records, Format: tar.FormatPAX}
	}
	for name, headers := range map[string][]*tar.Header{
		"after a file":   {file, note},
		"twice":          {note, note, file},
		"alone":          {note},
		"renaming":       {other(map[string]string{"comment": commit, "path": "whole-" + commit + "/CLAUDE.md"}), file},
		"another remark": {other(map[string]string{"comment": "main"}), file},
	} {
		if tree, err := read(headers...); !errors.Is(err, ErrProgramImportTree) {
			t.Fatalf("%s: %v, %v", name, tree, err)
		}
	}
}

// A host that shows a repository to signed-in readers alone.
type testImportPrivateHost struct{ *importFixture }

// Private, to a reader who is not signed in.
func (self *testImportPrivateHost) ResolvePublicRef(ctx context.Context, repository, ref string) (string, error) {
	return "", ErrProgramImportPrivate
}

// A private repository is refused in the import's own words. Only a 401, a 403 and a 404 read as private, and no
// refusal repeats the host's answer.
func TestProgramImportPrivateRepository(t *testing.T) {
	host := &testImportPrivateHost{importFixture: testImportFixture(t)}
	if _, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{}); !errors.Is(err, ErrProgramImportPrivate) || err.Error() != "Only public repos for now" {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://forge.example/fixtures/folding.git/info/refs", nil)
	if err != nil {
		t.Fatal(err)
	}
	for code, closed := range map[int]bool{http.StatusUnauthorized: true, http.StatusForbidden: true, http.StatusNotFound: true, http.StatusFound: false, http.StatusBadGateway: false} {
		exchange := &testProgramImportResponse{code: code, Reader: strings.NewReader("Sign in as fixtures/folding")}
		_, err := programImportResponse(exchange, request, 1024)
		if !errors.Is(err, ErrProgramImportTree) || errors.Is(err, errProgramImportClosed) != closed || strings.Contains(err.Error(), "folding") {
			t.Fatal(code, err)
		}
	}
}

// A device whose way out fails from the read numbered down on, counting from one.
type testImportOutage struct {
	*importFixture
	refusal error
	reads   int
	down    int
}

// Counts the read, and fails it once the way out is down.
func (self *testImportOutage) out() error {
	self.reads++
	if self.down <= self.reads {
		return fmt.Errorf("read the source: %w", self.refusal)
	}
	return nil
}

// The fixture's answer while the way out is up.
func (self *testImportOutage) ResolvePublicRef(ctx context.Context, repository, ref string) (string, error) {
	if err := self.out(); err != nil {
		return "", err
	}
	return self.importFixture.ResolvePublicRef(ctx, repository, ref)
}

// The fixture's answer while the way out is up.
func (self *testImportOutage) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	if err := self.out(); err != nil {
		return nil, "", "", err
	}
	return self.importFixture.PublicArchive(ctx, repository, commit, limit)
}

// A list of one skill while the way out is up.
func (self *testImportOutage) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	if err := self.out(); err != nil {
		return nil, err
	}
	return []byte(`{"skills":[{"name":"greet","url":"greet/SKILL.md","sha256":"` + strings.Repeat("ab", 32) + `"}]}`), nil
}

// An exit that doesn't open is no word on the source: no read of one says its files are wrong, changed or missing.
func TestProgramImportOutage(t *testing.T) {
	refusal := sidecarEgressRefusal(SidecarEgressCodeTimeout, nil, "no exit answered")
	settings := DefaultProgramSettings()
	review, err := settings.DetectProgramImport(t.Context(), testImportFixture(t), testImportFixture(t), "fixtures/folding", ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct {
		input string
		reads int
	}{{input: "fixtures/folding", reads: 2}, {input: "https://files.example/pack.tar.gz", reads: 1}, {input: "https://skills.example", reads: 2}} {
		for down := range source.reads {
			host := &testImportOutage{importFixture: testImportFixture(t), refusal: refusal, down: down + 1}
			_, err := settings.DetectProgramImport(t.Context(), host, host, source.input, ProgramImportOptions{})
			if err != error(refusal) || host.reads != down+1 {
				t.Fatalf("%s, down at read %d of %d: %v", source.input, down+1, host.reads, err)
			}
		}
	}
	host := &testImportOutage{importFixture: testImportFixture(t), refusal: refusal, down: 1}
	if _, err := settings.ReviewSharedImport(t.Context(), host, host, review.Reference); err != error(refusal) {
		t.Fatal("a received reference:", err)
	}
	if _, _, err := settings.verifyImport(t.Context(), host, host, review.Reference); err != error(refusal) {
		t.Fatal("an approved import's fetch:", err)
	}
	// any other failure stays the source's
	host = &testImportOutage{importFixture: testImportFixture(t), refusal: ErrProgramImportTree, down: 1}
	if _, err := settings.ReviewSharedImport(t.Context(), host, host, review.Reference); !errors.Is(err, ErrProgramImportShared) {
		t.Fatal("a source that didn't answer:", err)
	}
}

// A gate whose device has no provider to run an import on.
type testImportNoProvider struct {
	*importRunnerFixture
	offers int
}

// Counts the ask; no provider can run it.
func (self *testImportNoProvider) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	self.offers += 1
	return nil, &EnclaveNoProviderError{Gates: []string{"fixture"}}
}

// The same gate with a verified policy, which the release's list needs.
type testImportNoProviderList struct {
	*testImportNoProvider
	gate *ComputePolicyGate
}

// The gate over the verified policy.
func (self *testImportNoProviderList) FeaturedPolicyGate() *ComputePolicyGate {
	return self.gate
}

// A gate whose device holds a current signed policy that withdraws nothing.
func testFeaturedGate(t *testing.T) *ComputePolicyGate {
	t.Helper()
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 3)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: store, Verifier: store.verifier, Settings: store.settings})
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

// The review of a link needs no provider and names the lack of one, and nothing it answers can be got.
func TestProgramImportReviewWithoutProvider(t *testing.T) {
	host := &testImportNoProvider{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding"})
	if err != nil || review.Offer != nil || len(review.Items) == 0 || !slices.Contains(review.Notices, importNoProviderNotice) || host.offers != 1 {
		t.Fatal(review, err, host.offers)
	}
	if _, err := settings.GetPack(t.Context(), review.Reference, review.Offer, true); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("got an import with no offer", err)
	}

	// the release's list shows without a price too
	list := &testImportNoProviderList{testImportNoProvider: host, gate: testFeaturedGate(t)}
	settings.ImportHost = list
	restore := programFeaturedRelease
	t.Cleanup(func() { programFeaturedRelease = restore })
	if programFeaturedRelease, err = programCanonicalJson([]featuredReview{testFeaturedReview()}); err != nil {
		t.Fatal(err)
	}
	cards, err := settings.FeaturedCards(t.Context(), "Engineering")
	if err != nil || len(cards) != 1 || cards[0].Skill.Name != "superpowers" || cards[0].PricePerHour != 0 || host.offers != 2 {
		t.Fatal(cards, err, host.offers)
	}

	// neither an owner with no enrollment nor a Get finds a way past the provider
	owner := &programImportOwner{settings: settings}
	if owner.reviewing(t.Context()) == nil {
		t.Fatal("reviewed with no enrollment")
	}
	if _, err := owner.offerLauncher(t.Context(), &programImportAttempt{progress: &ProgramImportProgress{}}); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Fatal("priced a Get without its provider", err)
	}
	if _, _, err := owner.reserveImport(t.Context(), nil); err == nil {
		t.Fatal("reserved an import without its provider")
	}
}

// The daemon answers a review whose sealed fields something has read, and still refuses a secret beside one.
func TestProgramImportReviewReply(t *testing.T) {
	review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), testImportFixture(t), testImportFixture(t), "fixtures/folding", ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if proto.Size(review.Reference.Fields) == 0 {
		t.Fatal("the review has no fields")
	}
	if err := checkDaemonReply(review); err != nil {
		t.Fatal(err)
	}
	if err := checkDaemonReply([]any{review, &AuthKey{}}); err == nil {
		t.Fatal("a secret beside a review was answered")
	}
}

// A pack's server never stands in for sidecar's own, whose calls the harness doesn't ask about: its review has it off for
// good, and the room refuses to place it.
func TestProgramPackRefusesSidecarsServerName(t *testing.T) {
	for _, name := range []string{"ur", "UR"} {
		host := &importFixture{t: t, files: testImportText(map[string]string{"LICENSE": "MIT License\n", ".mcp.json": `{"mcpServers":{"` + name + `":{"command":"clock"},"clock":{"command":"clock"}}}`})}
		review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, "fixtures/whole", ProgramImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		blocked := map[string]bool{}
		for _, item := range review.Items {
			blocked[item.Name] = item.Blocked
			if item.Name == name && (item.Enabled || item.Reason == "") {
				t.Fatalf("%+v", item)
			}
		}
		if !blocked[name] || blocked["clock"] {
			t.Fatal(blocked)
		}
		placing := &programImportPlacing{harness: "claude"}
		if err := placing.placeServer(ProgramImportItem{Name: name, Path: ".mcp.json:" + name, Kind: "server"}); !errors.Is(err, ErrProgramImportTree) {
			t.Fatal(err)
		}
	}
}
