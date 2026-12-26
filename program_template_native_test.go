//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

// The product's own template provider (DESIGN-COMPUTE §41.21, §41.29) over a loopback host of synthetic tools, the
// in-memory evs stand-in and a container whose commands are this host's processes. Nothing here leaves the machine.
package sidecar

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The enclave's way out, which reaches only the test's own tool host.
type testTemplateSession struct {
	host *testTemplateToolHost
}

// Any name of the tools' is the test host's.
func (self *testTemplateSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.host.asked = append(self.host.asked, host)
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, ctx.Err()
}

// Dials the test's listener whatever the address.
func (self *testTemplateSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.host.server.Listener.Addr().String())
}

// Nothing is held.
func (self *testTemplateSession) Close() error { return nil }

// One https host of synthetic artifacts.
type testTemplateToolHost struct {
	server *httptest.Server
	files  map[string][]byte
	moved  map[string]string
	asked  []string
	served []string
}

// A host of files by path.
func newTestTemplateToolHost(t *testing.T) *testTemplateToolHost {
	t.Helper()
	host := &testTemplateToolHost{files: map[string][]byte{}, moved: map[string]string{}}
	host.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Cookie") != "" || request.Header.Get("Authorization") != "" {
			t.Error("a tool's host was sent a credential")
		}
		host.served = append(host.served, request.URL.Path)
		if location := host.moved[request.URL.Path]; location != "" {
			http.Redirect(writer, request, location, http.StatusFound)
			return
		}
		content, ok := host.files[request.URL.Path]
		if !ok {
			http.NotFound(writer, request)
			return
		}
		writer.Write(content)
	}))
	t.Cleanup(host.server.Close)
	return host
}

// The runner's tools over the host and a store of their own.
func (self *testTemplateToolHost) tools(t *testing.T, settings *ProgramSettings) *programTemplateTools {
	t.Helper()
	store := newEvsTestStore(t)
	return &programTemplateTools{settings: settings, fetch: DefaultFetchSettings(), store: func() SidecarStore { return store },
		open: func(ctx context.Context) (FetchSession, error) { return &testTemplateSession{host: self}, ctx.Err() },
		roots: func() *x509.CertPool {
			pool := x509.NewCertPool()
			pool.AddCert(self.server.Certificate())
			return pool
		}}
}

// Puts content at a path and answers its pin.
func (self *testTemplateToolHost) pin(name, version, format string, content []byte, commands map[string]string) *ProgramTemplateTool {
	address := "/" + name + "-" + version
	self.files[address] = content
	return &ProgramTemplateTool{Tool: name, Version: version, Platform: "linux/amd64", Url: "https://example.com" + address,
		Sha256: ProgramSha256(sha256.Sum256(content)).String(), Format: format, Commands: commands}
}

// Settings whose container directory is the test's own.
func testTemplateNativeSettings(t *testing.T) *ProgramSettings {
	t.Helper()
	settings := DefaultProgramSettings()
	// as a container's own directory is, it is no link's name
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings.TemplateWorkDirectory = directory
	return settings
}

// Another tool's bytes, a host that moved them off https and an unknown path are refused with a reason and kept
// nowhere; verified bytes are fetched once.
func TestProgramTemplateToolVerifiedBeforeKept(t *testing.T) {
	host := newTestTemplateToolHost(t)
	tools := host.tools(t, testTemplateNativeSettings(t))
	ctx := t.Context()
	good := host.pin("lint", "1.0", ProgramTemplateToolFile, []byte("#!/bin/sh\necho ok\n"), map[string]string{"lint": ""})
	read := func(tool *ProgramTemplateTool) (string, error) {
		reader, err := tools.artifact(ctx, tool)
		if err != nil {
			return "", err
		}
		defer reader.Close()
		content, err := io.ReadAll(reader)
		return string(content), err
	}
	for range 2 {
		if content, err := read(good); err != nil || content != "#!/bin/sh\necho ok\n" {
			t.Fatalf("the pinned artifact read %q %v", content, err)
		}
	}
	if len(host.served) != 1 {
		t.Fatalf("the host served %v for one kept artifact", host.served)
	}
	host.moved["/moved-1.0"] = "https://example.com/lint-1.0"
	moved := *good
	moved.Tool, moved.Url = "moved", "https://example.com/moved-1.0"
	other := *good
	other.Sha256 = ProgramSha256(sha256.Sum256([]byte("another release"))).String()
	if _, err := read(&other); err == nil || !strings.Contains(err.Error(), "checksum doesn't match the lockfile") {
		t.Fatalf("another release's bytes: %v", err)
	}
	host.moved["/plain-1.0"] = "http://example.com/lint-1.0"
	plain := *good
	plain.Tool, plain.Url, plain.Sha256 = "plain", "https://example.com/plain-1.0", other.Sha256
	var refusal *programTemplateRefusal
	if _, err := read(&plain); !errors.As(err, &refusal) || !refusal.passing || slices.Contains(host.asked, "") {
		t.Fatalf("a redirect off https: %v", err)
	}
	gone := plain
	gone.Url = "https://example.com/none"
	if _, err := read(&gone); !errors.As(err, &refusal) || !refusal.passing || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("a missing artifact: %v", err)
	}
	directory, err := tools.directory()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := directory.List("")
	if err != nil || len(entries) != 1 || entries[0].Name != good.Sha256 {
		t.Fatalf("the store keeps %+v %v", entries, err)
	}
	// a redirect that stays on https is followed, and its bytes held to the pin as any
	if err := directory.Remove(good.Sha256); err != nil {
		t.Fatal(err)
	}
	if content, err := read(&moved); err != nil || content == "" || !slices.Contains(host.served, "/moved-1.0") {
		t.Fatalf("a redirect on https: %q %v", content, err)
	}
}

// Two archives as a release packs them.
func testTemplateArchives(t *testing.T, files map[string]string) (tarGz []byte, zipped []byte) {
	t.Helper()
	var packed, zipBytes bytes.Buffer
	gz := gzip.NewWriter(&packed)
	archive := tar.NewWriter(gz)
	zipWriter := zip.NewWriter(&zipBytes)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(files[name])), Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(archive, files[name]); err != nil {
			t.Fatal(err)
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0o755)
		entry, err := zipWriter.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []io.Closer{archive, gz, zipWriter} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return packed.Bytes(), zipBytes.Bytes()
}

// Each check runs the pinned command, before any of the machine's own of that name, in a copy that nothing outlives: a
// report the repository already holds is never read as the check's, and what a check writes is no change.
func TestProgramTemplateSandboxChecks(t *testing.T) {
	ctx := t.Context()
	host := newTestTemplateToolHost(t)
	settings := testTemplateNativeSettings(t)
	tools := host.tools(t, settings)
	container := NewHarnessProcessContainerForTest(t, t.TempDir())
	sandbox := newProgramTemplateSandbox(container, nil, settings, "")
	tarGz, zipped := testTemplateArchives(t, map[string]string{
		"pkg/bin/git": "#!/bin/sh\necho pinned git \"$DO_NOT_TRACK\"; cat a.txt; echo stray > written.txt; exit 3\n", "pkg/README": "text"})
	writes := []byte("#!/bin/sh\n[ -e report.xml ] && exit 9\necho \"<testsuite/>\" > report.xml\necho noise\n")
	pinned := []*ProgramTemplateTool{
		host.pin("git", "9", ProgramTemplateToolTarGz, tarGz, map[string]string{"git": "pkg/bin/git"}),
		host.pin("ziptool", "1", ProgramTemplateToolZip, zipped, map[string]string{"ziptool": "pkg/bin/git"}),
		host.pin("suite", "1", ProgramTemplateToolFile, writes, map[string]string{"suite": ""}),
	}
	// a linter's own rules are checks of their own over its one artifact
	rules := *pinned[2]
	rules.Tool = "suite rules"
	pinned = append(pinned, &rules)
	if err := tools.lay(ctx, sandbox, pinned); err != nil {
		t.Fatal(err)
	}
	if len(host.served) != 3 {
		t.Fatalf("three artifacts of four checks were fetched as %v", host.served)
	}
	clash := *pinned[0]
	clash.Commands = map[string]string{"suite": "pkg/bin/git"}
	if err := tools.lay(ctx, sandbox, append(slices.Clone(pinned), &clash)); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("two artifacts gave one command: %v", err)
	}
	if err := tools.lay(ctx, sandbox, pinned); err != nil {
		t.Fatal(err)
	}
	tree := map[string]string{"a.txt": "alpha\n", "dir/run.sh": "#!/bin/sh\n", "report.xml": "forged"}
	base := &programTemplateTree{entries: map[string]EvsGitRawEntry{"dir/run.sh": {CanonMode: EvsGitModeExecutable}}}
	env := map[string]string{"DO_NOT_TRACK": "1"}
	output, exit, err := sandbox.check(ctx, tree, base, ProgramTemplateCheck{Tool: "git", Version: "9", Command: []string{"git", "check"}}, env)
	if err != nil || exit != 3 || string(output) != "pinned git 1\nalpha\n" {
		t.Fatalf("the pinned command answered %q %d %v", output, exit, err)
	}
	output, exit, err = sandbox.check(ctx, tree, base, ProgramTemplateCheck{Tool: "suite", Version: "1", Command: []string{"suite", "--junitxml=report.xml"}}, env)
	if err != nil || exit != 0 || strings.TrimSpace(string(output)) != "<testsuite/>" {
		t.Fatalf("the suite's own report read %q %d %v", output, exit, err)
	}
	// a tool that writes whole paths names the same file alike in every copy
	for _, form := range [][2]string{
		{`printf '[{"filename":"%s/dir/a.py"}]' "$PWD"`, `[{"filename":"dir/a.py"}]`},
		{`printf '{"uri":"file://%s/dir/a.kt","id":"path+file://%s#a@1"}' "$PWD" "$PWD"`, `{"uri":"dir/a.kt","id":"path+file://.#a@1"}`},
		{`printf '{"file":"%s"}' "$PWD/dir/a.swift" | sed 's,/,\\/,g'`, `{"file":"dir\/a.swift"}`},
	} {
		for range 2 {
			output, _, err := sandbox.check(ctx, tree, base, ProgramTemplateCheck{Tool: "names", Version: "1", Command: []string{"sh", "-c", form[0]}}, env)
			if err != nil || strings.TrimSpace(string(output)) != form[1] {
				t.Fatalf("whole paths read %q %v, want %q", output, err, form[1])
			}
		}
	}
	var missing *exec.Error
	if _, _, err := sandbox.check(ctx, tree, base, ProgramTemplateCheck{Tool: "none", Version: "1", Command: []string{"ur-no-such-tool"}}, env); !errors.As(err, &missing) || missing.Name != "ur-no-such-tool" {
		t.Fatalf("a missing command: %v", err)
	}
	if err := sandbox.writeTree(ctx, "tree", tree, base); err != nil {
		t.Fatal(err)
	}
	if read, err := sandbox.readTree(ctx, "tree"); err != nil || !maps.Equal(read, tree) {
		t.Fatalf("the checkout reads back %v %v", read, err)
	}
	if outcome, err := sandbox.exec(ctx, &programTemplateCommand{argv: []string{"sh", "-c", "test -x tree/dir/run.sh && test ! -x tree/a.txt && ls"}, limit: 1024}); err != nil || outcome.exitCode != 0 || strings.Contains(outcome.stdout, "check-") {
		t.Fatalf("modes or copies left: %+v %v", outcome, err)
	}
	settings.TemplateTreeMaxByteCount = 4
	if _, err := sandbox.readTree(ctx, "tree"); err == nil {
		t.Fatal("a checkout past the bound was read")
	}
	if err := sandbox.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.exec(ctx, &programTemplateCommand{argv: []string{"true"}}); err == nil {
		t.Fatal("a closed checkout ran a command")
	}
}

// An archive that would write outside its own tool, or name a command it does not hold, is never unpacked.
func TestProgramTemplateToolArchivesStayInside(t *testing.T) {
	host := newTestTemplateToolHost(t)
	settings := testTemplateNativeSettings(t)
	tools := host.tools(t, settings)
	container := NewHarnessProcessContainerForTest(t, t.TempDir())
	for name, files := range map[string]map[string]string{"outside": {"../../bin/sh": "x"}, "absolute": {"/bin/x": "x"}, "absent": {"other": "x"}} {
		tarGz, zipped := testTemplateArchives(t, files)
		for format, content := range map[string][]byte{ProgramTemplateToolTarGz: tarGz, ProgramTemplateToolZip: zipped} {
			sandbox := newProgramTemplateSandbox(container, nil, settings, "")
			if err := tools.lay(t.Context(), sandbox, []*ProgramTemplateTool{host.pin(name, format, format, content, map[string]string{"tool": "tool"})}); err == nil {
				t.Errorf("a %s archive with a path %s was laid out", format, name)
			}
			if err := sandbox.Close(); err != nil {
				t.Error(err)
			}
		}
	}
}

// The member's repository as an offer reads it, the approved commit under a moved main, and the template's own branch:
// a repeat adds no commit, and a branch outside ur/<template>/, a link or a commit main lost is refused.
func TestProgramTemplateRepositories(t *testing.T) {
	ctx := t.Context()
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("go.mod", ".golangci.yml", "dir/b.go")
	write := func(name, content string) {
		t.Helper()
		if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: name, Content: strings.NewReader(content), AgentLabel: "agent one"}); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example\n")
	repositories := newProgramTemplateRepositories(func() *EvsClient { return writer.test.client }, testTemplateNativeSettings(t))
	defer repositories.Close()
	first, err := repositories.tree(ctx, programTemplatePlace{repoId: writer.world.repoId}, "")
	if err != nil || !slices.Equal(first.names(), []string{"go.mod"}) {
		t.Fatalf("main holds %+v %v", first, err)
	}
	write("dir/b.go", "package b\n")
	now, err := repositories.tree(ctx, programTemplatePlace{repoId: writer.world.repoId}, "")
	if err != nil || !slices.Equal(now.names(), []string{"dir/b.go", "go.mod"}) || now.base == first.base {
		t.Fatalf("the moved main holds %+v %v", now, err)
	}
	approved, err := repositories.tree(ctx, programTemplatePlace{repoId: writer.world.repoId}, first.base)
	if err != nil || approved.base != first.base || !slices.Equal(approved.names(), first.names()) {
		t.Fatalf("the approved commit holds %+v %v", approved, err)
	}
	texts, err := repositories.texts(ctx, programTemplatePlace{repoId: writer.world.repoId}, now, now.names())
	if err != nil || !maps.Equal(texts, map[string]string{"go.mod": "module example\n", "dir/b.go": "package b\n"}) {
		t.Fatalf("the texts read %v %v", texts, err)
	}
	if _, err := repositories.tree(ctx, programTemplatePlace{repoId: writer.world.repoId}, strings.Repeat("1", 40)); err == nil {
		t.Fatal("a commit main never held was read")
	}
	for _, branch := range []string{"main", "ur/guardrails", "guardrails/install", "ur/../main", "ur/" + writer.world.signer.sidecarId.String() + "/x"} {
		if _, err := repositories.publish(ctx, &programTemplatePublish{Place: programTemplatePlace{repoId: writer.world.repoId}, Branch: branch, Base: now.base, Files: map[string]string{"a": "b"}, Message: "x"}); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("branch %q was written: %v", branch, err)
		}
	}
	if !templateBranchOf("guardrails", "ur/guardrails/install") || templateBranchOf("guardrails", "ur/mutation/install") || templateBranchOf("", "ur//install") {
		t.Fatal("one template's branches are another's")
	}
}

// The enclave writes to a repository on evs by its own right, which no approval gives it, so where it has none the person
// is told before they approve anything: its first run would only stop there.
func TestProgramTemplateOfferNeedsAWriter(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("go.mod")
	if _, err := writer.repo.WriteAtTip(t.Context(), &EvsWriteAtTipArgs{Path: "go.mod", Content: strings.NewReader("module example\n"), AgentLabel: "agent one"}); err != nil {
		t.Fatal(err)
	}
	settings := testTemplateNativeSettings(t)
	repositories := newProgramTemplateRepositories(func() *EvsClient { return writer.test.client }, settings)
	defer repositories.Close()
	approved := &programTemplateApproved{RunnerId: NewId(), Runner: "build box", Model: "synthetic-model"}
	writers := map[Id]bool{}
	native := &programTemplateNative{settings: settings, repositories: repositories,
		writes: func(repoId, runner Id) bool { return repoId == writer.world.repoId && writers[runner] }}
	offer, err := native.TemplateOffer(approved.bind(t.Context()), ProgramTemplateOwner{}, writer.world.repoId.String(), "build")
	var refusal *programTemplateRefusal
	if offer != nil || !errors.As(err, &refusal) || refusal.reason != "build box can't write to this repository. Give it access as a writer first." {
		t.Fatalf("a template for an enclave that only reads was offered: %+v, %v", offer, err)
	}
	writers[approved.RunnerId] = true
	offer, err = native.TemplateOffer(approved.bind(t.Context()), ProgramTemplateOwner{}, writer.world.repoId.String(), "build")
	if err != nil || offer.RunnerId != approved.RunnerId || offer.Files["go.mod"] == "" {
		t.Fatalf("the template for an enclave that writes: %+v, %v", offer, err)
	}
}

// A pack is taken only whole: each object once, in order, under the pack's own checksum and the bounds.
func TestProgramTemplatePackRead(t *testing.T) {
	settings := DefaultProgramTemplateDeliverySettings()
	pack := newTemplatePack(settings.PackMaxByteCount)
	want := []string{}
	for _, content := range []string{"", "one", strings.Repeat("a long blob ", 400)} {
		if _, err := pack.add(evsGitBlobKind, []byte(content)); err != nil {
			t.Fatal(err)
		}
		want = append(want, content)
	}
	data, err := pack.bytes()
	if err != nil {
		t.Fatal(err)
	}
	read := func(data []byte, settings *ProgramTemplateDeliverySettings) ([]string, error) {
		found := []string{}
		err := templateReadPack(data, settings, func(kind string, content []byte) error {
			if kind != evsGitBlobKind {
				t.Errorf("a blob read as %s", kind)
			}
			found = append(found, string(content))
			return nil
		})
		return found, err
	}
	if found, err := read(data, settings); err != nil || !slices.Equal(found, want) {
		t.Fatalf("the pack holds %d objects, %v", len(found), err)
	}
	flipped := slices.Clone(data)
	flipped[len(flipped)/2] ^= 1
	small := *settings
	small.ObjectMaxByteCount = 8
	for name, refused := range map[string]func() error{
		"a changed byte": func() error { _, err := read(flipped, settings); return err },
		"a cut pack":     func() error { _, err := read(data[:len(data)-1], settings); return err },
		"no pack":        func() error { _, err := read(nil, settings); return err },
		"a large object": func() error { _, err := read(data, &small); return err },
	} {
		if err := refused(); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
