//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An inventory is read whole, and a tool comes with what it needs, laid down first.
func TestProgramTemplateTools(t *testing.T) {
	pin := ProgramSha256(sha256.Sum256([]byte("tool"))).String()
	row := func(tool string, more string) string {
		return `{"tool":"` + tool + `","version":"1","sha256":"` + pin + `"` + more + `}`
	}
	inventory := func(rows ...string) []byte {
		return []byte(`{"format":1,"platform":"linux/amd64","tools":[` + strings.Join(rows, ",") + `]}`)
	}
	tools, err := readTemplateTools(inventory(row("Go", ""), row("deadcode", `,"needs":["Go@1"]`)))
	if err != nil {
		t.Fatal(err)
	}
	stack, err := tools.stack("deadcode", "1")
	if err != nil || len(stack) != 2 || stack[0].Tool != "Go" || stack[1].file() != "deadcode@1.tar" {
		t.Fatal("wrong stack", stack, err)
	}
	if _, err := tools.stack("deadcode", "2"); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal("an unpinned version", err)
	}
	// a command of a tool that a check names as a tool of its own
	tools, err = readTemplateTools(inventory(row("Go", `,"names":["go fix"]`), row("deadcode", `,"needs":["Go@1"]`)))
	if err != nil {
		t.Fatal(err)
	}
	stack, err = tools.stack("go fix", "1")
	if err != nil || len(stack) != 1 || stack[0].file() != "go@1.tar" || tools.pins()["go fix@1"] != stack[0].Sha256 {
		t.Fatal("wrong stack of a tool's command", stack, err)
	}
	for name, raw := range map[string][]byte{
		"a needed tool that is missing": inventory(row("deadcode", `,"needs":["Go@1"]`)),
		"a command without a name":      inventory(row("Go", `,"names":[""]`)),
		"a command that is a tool":      inventory(row("Go", `,"names":["deadcode"]`), row("deadcode", "")),
		"a command twice":               inventory(row("Go", `,"names":["go fix","go fix"]`)),
		"the same file twice":           inventory(row("Go", ""), row("go", "")),
		"a report outside the checkout": inventory(row("Go", `,"report":"../out"`)),
		"a tool in another folder":      inventory(row("a/b", "")),
		"another platform":              []byte(`{"format":1,"platform":"linux/arm64","tools":[]}`),
	} {
		if _, err := readTemplateTools(raw); err == nil {
			t.Error("accepted", name)
		}
	}
	release, err := readTemplateTools(templateToolFile)
	if err != nil {
		t.Fatal("the release's own inventory", err)
	}
	// Go's own commands have the pinned Go's bytes, on both ways to a checkout
	shipped := releaseTemplateTools(templateImagePlatform)
	for _, name := range []string{"go fix@1.27.5", "go mod tidy@1.27.5", "go fuzz@1.27.5"} {
		if tool := shipped[name]; release.tools[name] != release.tools["Go@1.27.5"] || tool == nil || tool.image == nil || tool.image.file() != "go@1.27.5.tar" {
			t.Errorf("%s has not the pin of its Go", name)
		}
	}
}

// What a tool says of one tree reads the same from any guest: the check before a change is compared with the one after it.
func TestProgramTemplateGuestReportNamesNoGuest(t *testing.T) {
	var reports []string
	for _, name := range []string{"01", "02"} {
		guest := &templateGuest{dir: templateGuestRoot + name}
		reports = append(reports, string(guest.named([]byte("Diff in "+guest.work()+"/src/main.rs:2:\n{\"cwd\":\""+guest.work()+"\",\"tmp\":\""+guest.dir+"/tmp/x\"}"))))
	}
	if want := "Diff in src/main.rs:2:\n{\"cwd\":\"/guest/work\",\"tmp\":\"/guest/tmp/x\"}"; reports[0] != want || reports[1] != want {
		t.Errorf("reports %q, want %q", reports, want)
	}
}

// A checkout read back holds plain files and the links it was given, and nothing else.
func TestProgramTemplateGuestTar(t *testing.T) {
	read := func(headers ...*tar.Header) (map[string]string, error) {
		raw := &bytes.Buffer{}
		out := tar.NewWriter(raw)
		for _, header := range headers {
			if header.Typeflag == tar.TypeReg {
				header.Size = 1
			}
			if err := out.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if header.Typeflag == tar.TypeReg {
				out.Write([]byte("x"))
			}
		}
		out.Close()
		return readTemplateGuestTar(raw, map[string]string{"link": "a.go"})
	}
	file := func(name string) *tar.Header { return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644} }
	link := func(name string, to string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: to}
	}
	files, err := read(&tar.Header{Typeflag: tar.TypeDir, Name: "./"}, file("./a.go"), link("./link", "a.go"))
	if err != nil || !maps.Equal(files, map[string]string{"a.go": "x"}) {
		t.Fatal(files, err)
	}
	for name, headers := range map[string][]*tar.Header{
		"a new link":              {link("./other", "a.go")},
		"a link that moved":       {link("./link", "/etc/passwd")},
		"a file in a link's name": {file("./link")},
		"a file twice":            {file("./a.go"), file("a.go")},
		"a path out of the tree":  {file("./../a.go")},
		"a device":                {{Typeflag: tar.TypeChar, Name: "./null"}},
	} {
		if _, err := read(headers...); !errors.Is(err, errTemplateGuest) {
			t.Error("accepted", name, err)
		}
	}
}

type templateTestInstall struct {
	target   ProgramTemplateCheckout
	prepared map[string]string
	delivery *ProgramTemplateDelivery
	// the slow tool began, and ended
	began, waits chan struct{}
	closed       bool
}

type templateTestToolFile struct{ *bytes.Reader }

func (self templateTestToolFile) Close() error { return nil }

func (self *templateTestInstall) Current(ctx context.Context, target ProgramTemplateCheckout) error {
	if target != self.target {
		return ErrProgramStandingNotCovered
	}
	return ctx.Err()
}

func (self *templateTestInstall) Tool(ctx context.Context, tool string, version string) (io.ReadCloser, ProgramSha256, error) {
	if tool != "lint" {
		return nil, ProgramSha256{}, ErrProgramTemplateUnavailable
	}
	return templateTestToolFile{Reader: bytes.NewReader([]byte("tool bytes"))}, sha256.Sum256([]byte("tool bytes")), nil
}

func (self *templateTestInstall) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	if self.delivery == nil {
		return nil, nil
	}
	return &self.delivery.Result, nil
}

func (self *templateTestInstall) Prepare(ctx context.Context, files map[string]string) error {
	self.prepared = files
	return nil
}

func (self *templateTestInstall) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if check.Tool == "slow" {
		close(self.began)
		<-ctx.Done()
		close(self.waits)
		return nil, 0, ctx.Err()
	}
	return []byte(check.Tool + env["CI"]), 1, nil
}

func (self *templateTestInstall) Changes(ctx context.Context) (map[string]string, error) {
	return self.prepared, nil
}

func (self *templateTestInstall) Commit(ctx context.Context, target ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	self.delivery = delivery
	return nil
}

func (self *templateTestInstall) Close() error { self.closed = true; return nil }

// Every call of an installation gives over a connection what it gives beside the checkout, a file's bytes as they are.
func TestProgramTemplateRemoteInstall(t *testing.T) {
	target := ProgramTemplateCheckout{Owner: ProgramTemplateOwner{DeviceId: NewId()}, Template: "guardrails", InstallEntryId: NewId()}
	open := func(install *templateTestInstall) (*templateRoomRemote, chan struct{}) {
		device, enclave := net.Pipe()
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			defer enclave.Close()
			serveTemplateInstall(t.Context(), enclave, install, target, func() bool { return true })
		}()
		return &templateRoomRemote{stream: device, target: target}, ended
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	install := &templateTestInstall{target: target}
	remote, ended := open(install)
	if err := remote.Current(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := remote.Current(ctx, ProgramTemplateCheckout{}); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatal("another checkout", err)
	}
	if _, _, err := remote.Tool(ctx, "other", "1"); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal("an unknown tool", err)
	}
	tool, pin, err := remote.Tool(ctx, "lint", "1")
	if err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(tool, head); err != nil || string(head) != "tool" || pin != sha256.Sum256([]byte("tool bytes")) {
		t.Fatal("wrong tool", string(head), err)
	}
	// the rest is read past, so that the next answer is found
	if err := tool.Close(); err != nil {
		t.Fatal(err)
	}
	if receipt, err := remote.Receipt(ctx); receipt != nil || err != nil {
		t.Fatal("a receipt before the delivery", receipt, err)
	}
	files := map[string]string{"a.bin": "\xff\x00\xfe", "b.go": "package b\n"}
	if err := remote.Prepare(ctx, files); err != nil || !maps.Equal(install.prepared, files) {
		t.Fatal("changed files", err)
	}
	output, exit, err := remote.Check(ctx, ProgramTemplateCheck{Tool: "lint"}, pin, map[string]string{"CI": "true"})
	if err != nil || exit != 1 || string(output) != "linttrue" {
		t.Fatal("wrong check", string(output), exit, err)
	}
	if changes, err := remote.Changes(ctx); err != nil || !maps.Equal(changes, files) {
		t.Fatal("wrong changes", err)
	}
	delivery := &ProgramTemplateDelivery{Branch: "ur/guardrails/install", Title: "Install", Files: files, Result: ProgramTemplateResult{Findings: 3}}
	if err := remote.Commit(ctx, target, delivery); err != nil || !maps.Equal(install.delivery.Files, files) || install.delivery.Title != "Install" {
		t.Fatal("wrong delivery", err)
	}
	if receipt, err := remote.Receipt(ctx); err != nil || receipt == nil || *receipt != delivery.Result {
		t.Fatal("wrong receipt", receipt, err)
	}
	remote.Close()
	<-ended

	// a device that goes away ends the check it waited for
	install = &templateTestInstall{target: target, began: make(chan struct{}), waits: make(chan struct{})}
	remote, ended = open(install)
	short, stop := context.WithCancel(ctx)
	go func(began chan struct{}) {
		<-began
		stop()
	}(install.began)
	if _, _, err := remote.Check(short, ProgramTemplateCheck{Tool: "slow"}, pin, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("an ended check", err)
	}
	<-install.waits
	<-ended
}

type templateTestCheckOnly struct{ *templateTestRunWork }

func (self templateTestCheckOnly) Fixes() bool { return false }

// A checker that proposes nothing needs no suite, records what it found and never asks a model.
func TestProgramTemplateRunOnlyChecks(t *testing.T) {
	run, work := testTemplateRepair("clean")
	run.work = templateTestCheckOnly{templateTestRunWork: work}
	run.checks = slices.Clone(run.checks[:1])
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if err != nil || result.tree != nil || result.attempts != 0 || result.left != 1 || len(result.observations) != 1 || len(work.requests) != 0 {
		t.Fatalf("%+v %v", result, err)
	}
	run.work = work
	if _, err := run.run(ctx); !errors.Is(err, errTemplateReport) {
		t.Fatal("a fix without a suite", err)
	}
}

// The repository's copy follows its main branch, and a branch that doesn't stand has nothing.
func TestProgramTemplateGit(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("a.go", "docs/b.md")
	ctx := t.Context()
	git := &templateGit{evs: writer.repo.client, repoId: writer.repo.repoId}
	for name, text := range map[string]string{"a.go": "package a\n", "docs/b.md": "text\n"} {
		if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: name, Content: strings.NewReader(text), AgentLabel: "agent one"}); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := git.head(ctx)
	if err != nil || len(tree.files) != 2 || len(tree.links) != 0 {
		t.Fatal(tree, err)
	}
	texts, err := git.texts(ctx, tree.files, func(name string) bool { return name == "a.go" })
	if err != nil || !maps.Equal(texts, map[string]string{"a.go": "package a\n"}) {
		t.Fatal(texts, err)
	}
}
