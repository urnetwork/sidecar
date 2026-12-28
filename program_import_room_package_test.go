//go:build !ios_extension && !sidecar_http && !js

// Claude Code in an import's room (program_import_room_package.go): fetched from its publisher before anything of the
// pack runs, never but as the release pins it, and laid down where neither the pack's setup nor the harness's own user
// has a say. With it, what a room does over a disk that a setup already wrote to, and beside a setup that did not end.
// The publisher is a TLS server in memory with a certificate of its own.
package sidecar

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The program the tests' package holds.
const importPackageTestProgram = "the harness as its publisher built it"

// The harness's publisher: one package at its address, and how each dial was answered.
type importPackageTestPublisher struct {
	t           *testing.T
	certificate tls.Certificate
	roots       *x509.CertPool
	addresses   []netip.Addr
	row         *programImportPackage
	// Answers a request, the package where nil.
	answer func(out io.Writer)

	stateLock sync.Mutex
	content   []byte
	requests  []string
}

// A publisher of a small package for Claude Code.
func newImportPackageTestPublisher(t *testing.T) *importPackageTestPublisher {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "import package test"}, DNSNames: []string{programImportPackageHost},
		NotBefore: time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	self := &importPackageTestPublisher{
		t: t, certificate: tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, roots: x509.NewCertPool(), addresses: []netip.Addr{netip.MustParseAddr("203.0.113.9")},
	}
	self.roots.AddCert(certificate)
	self.publish([]tar.Header{{Name: "package/package.json", Mode: 0o644}, {Name: "package/claude", Mode: 0o755}, {Name: "package/lib/tool", Mode: 0o755}, {Name: "elsewhere", Mode: 0o644}})
	return self
}

// Publishes a package of these entries, a file's content its program's, and pins it as a release does.
func (self *importPackageTestPublisher) publish(entries []tar.Header) {
	self.t.Helper()
	content := &bytes.Buffer{}
	packed := gzip.NewWriter(content)
	archive := tar.NewWriter(packed)
	for _, entry := range entries {
		data := []byte(importPackageTestProgram)
		if entry.Typeflag == 0 {
			entry.Typeflag, entry.Size = tar.TypeReg, int64(len(data))
		} else {
			data = nil
		}
		if err := archive.WriteHeader(&entry); err != nil {
			self.t.Fatal(err)
		}
		if _, err := archive.Write(data); err != nil {
			self.t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), packed.Close()); err != nil {
		self.t.Fatal(err)
	}
	digest := sha512.Sum512(content.Bytes())
	self.content = content.Bytes()
	self.row = &programImportPackage{
		Harness: "claude", Version: "2.1.999", Address: "https://" + programImportPackageHost + "/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.999.tgz",
		Integrity: base64.StdEncoding.EncodeToString(digest[:]), ByteCount: int64(content.Len()), Folder: "package", Program: "claude",
	}
}

// One end of a connection in memory that keeps what the other end has not read, as a socket does: a daemon that refuses
// the certificate says so while the rest of the publisher's handshake is still on its way.
type importPackageTestConn struct {
	*socketPipeEnd
}

// The addresses of nothing: the test's connections have none.
func (self *importPackageTestConn) LocalAddr() net.Addr { return &net.TCPAddr{} }

// See LocalAddr.
func (self *importPackageTestConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// See net.Conn.
func (self *importPackageTestConn) SetDeadline(at time.Time) error {
	return errors.Join(self.SetReadDeadline(at), self.SetWriteDeadline(at))
}

// Serves one connection in memory.
func (self *importPackageTestPublisher) dial(addresses []netip.Addr) (net.Conn, error) {
	nearEnd, farEnd := newSocketStreamPipe(64 * 1024)
	near, far := &importPackageTestConn{socketPipeEnd: nearEnd}, &importPackageTestConn{socketPipeEnd: farEnd}
	go func() {
		defer far.Close()
		conn := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{self.certificate}, NextProtos: []string{"http/1.1"}})
		defer conn.Close()
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		self.stateLock.Lock()
		self.requests = append(self.requests, addresses[0].String()+" "+request.Method+" "+request.Host+request.URL.Path)
		content, answer := self.content, self.answer
		self.stateLock.Unlock()
		if answer != nil {
			answer(conn)
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(content))
		conn.Write(content)
	}()
	return near, nil
}

// The requests it had.
func (self *importPackageTestPublisher) asked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// What the room keeps of a package on its own disk: nothing once it is laid down, or was refused.
func (self *importRoomsTestWorld) scratchFiles() []string {
	self.t.Helper()
	entries, err := os.ReadDir(self.room.args.ScratchPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Reserves the import's room and answers its enclave, ready for the setup.
func (self *importRoomsTestWorld) guest() ProgramImportEnclave {
	self.t.Helper()
	guest, err := self.reserve().setupGuest(self.ctx, self.target)
	if err != nil {
		self.t.Fatal(err)
	}
	return guest
}

// The harness is on the daemon's disk, checked, before the pack's setup starts, and no place in the container shows it
// yet. What the setup put at its names, as the container's root, is gone once it is laid down; and the seal covers it.
func TestProgramImportRoomFetchesTheHarness(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.programs["./setup.sh"] = func(root string, spec *EnclaveContainerExec) int {
		if len(world.publisher.asked()) != 1 {
			t.Error("the setup ran before the harness was fetched")
		}
		held := world.scratchFiles()
		// the pack's own archive lies there too
		if len(held) != 2 {
			t.Errorf("the daemon holds %v", held)
		}
		if _, err := os.Lstat(filepath.Join(root, programImportProgramFolder)); !errors.Is(err, os.ErrNotExist) {
			t.Error("the setup sees the harness", err)
		}
		for _, folder := range []string{"usr/local/sbin", "usr/local/bin", "usr/local/lib", "home/agent/own"} {
			if err := os.MkdirAll(filepath.Join(root, folder), 0o777); err != nil {
				t.Error(err)
			}
		}
		for _, name := range []string{"usr/local/sbin/claude", "usr/local/bin/claude", "home/agent/own/claude"} {
			if err := os.WriteFile(filepath.Join(root, name), []byte("the pack's own"), 0o755); err != nil {
				t.Error(err)
			}
		}
		return boolCode(os.Symlink("../../../home/agent/own", filepath.Join(root, programImportProgramFolder)) == nil)
	}
	world.programs["ur"] = func(ur func(string, *EnclaveContainerExec) int) func(string, *EnclaveContainerExec) int {
		return func(root string, spec *EnclaveContainerExec) int {
			if world.text(programImportProgramFolder+"/claude") != importPackageTestProgram {
				t.Error("ur install ran before the harness was there")
			}
			return ur(root, spec)
		}
	}(world.programs["ur"])
	guest := world.guest()
	if _, err := world.setup(guest); err != nil {
		t.Fatal(err)
	}
	if want := []string{"203.0.113.9 GET " + strings.TrimPrefix(world.publisher.row.Address, "https://")}; !slices.Equal(world.publisher.asked(), want) {
		t.Fatalf("the publisher was asked %q", world.publisher.asked())
	}
	if err := world.install(guest); err != nil {
		t.Fatal(err)
	}
	if held := world.scratchFiles(); len(held) != 0 {
		t.Errorf("the daemon still holds %v", held)
	}
	if target, err := os.Readlink(filepath.Join(world.layer, "usr/local/bin/claude")); err != nil || target != "/"+programImportProgramFolder+"/claude" {
		t.Error("the command leads to", target, err)
	}
	for name, mode := range map[string]os.FileMode{
		programImportProgramFolder: os.ModeDir | 0o755, programImportProgramFolder + "/claude": 0o755, programImportProgramFolder + "/lib/tool": 0o755,
		programImportProgramFolder + "/package.json": 0o644, "usr/local/bin": os.ModeDir | 0o755, "usr/local/sbin": os.ModeDir | 0o755,
	} {
		if info, err := os.Lstat(filepath.Join(world.layer, name)); err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
	for _, name := range []string{"usr/local/sbin/claude", programImportProgramFolder + "/elsewhere"} {
		if _, err := os.Lstat(filepath.Join(world.layer, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is there: %v", name, err)
		}
	}
	if world.text("home/agent/own/claude") != "the pack's own" {
		t.Error("a link of the pack's led the harness into the harness's own home")
	}
	seal := func() ProgramSha256 {
		t.Helper()
		config, err := guest.Configuration(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		seal, err := importConfigurationSeal(config)
		if err != nil {
			t.Fatal(err)
		}
		return seal
	}
	sealed := seal()
	first := filepath.Join(world.layer, "usr/local/sbin/claude")
	if err := os.WriteFile(first, []byte("another"), 0o755); err != nil {
		t.Fatal(err)
	}
	if seal() == sealed {
		t.Error("a program before the harness's own changes no seal")
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if seal() != sealed {
		t.Error("the same files have another seal")
	}
	if err := os.WriteFile(filepath.Join(world.layer, programImportProgramFolder, "claude"), []byte("another"), 0o755); err != nil {
		t.Fatal(err)
	}
	if seal() == sealed {
		t.Error("a changed harness changes no seal")
	}
}

// Anything but the pinned package ends the setup before a container starts, with a page that says which harness it was
// and no word of the host's.
func TestProgramImportRoomRefusesAnotherPackage(t *testing.T) {
	say := func(answer string) func(io.Writer) {
		return func(out io.Writer) { io.WriteString(out, answer) }
	}
	for name, change := range map[string]func(*importPackageTestPublisher){
		"other bytes": func(publisher *importPackageTestPublisher) { publisher.content[len(publisher.content)-1] ^= 1 },
		"cut": func(publisher *importPackageTestPublisher) {
			publisher.content = publisher.content[:len(publisher.content)-1]
		},
		"longer": func(publisher *importPackageTestPublisher) {
			content := publisher.content
			publisher.answer = func(out io.Writer) { fmt.Fprintf(out, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n%sx", content) }
		},
		"a redirect": func(publisher *importPackageTestPublisher) {
			publisher.answer = say("HTTP/1.1 302 Found\r\nLocation: https://files.mirror.example/said\r\nContent-Length: 0\r\n\r\n")
		},
		"not there": func(publisher *importPackageTestPublisher) {
			publisher.answer = say("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nsaid")
		},
		"nothing": func(publisher *importPackageTestPublisher) { publisher.answer = func(io.Writer) {} },
		"a private address": func(publisher *importPackageTestPublisher) {
			publisher.addresses = []netip.Addr{netip.MustParseAddr("10.0.0.7")}
		},
		"another authority": func(publisher *importPackageTestPublisher) { publisher.roots = x509.NewCertPool() },
		"no address at all": func(publisher *importPackageTestPublisher) { publisher.addresses = nil },
		"one among them all": func(publisher *importPackageTestPublisher) {
			publisher.addresses = append(publisher.addresses, netip.MustParseAddr("169.254.169.254"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newImportRoomsTestWorld(t)
			change(world.publisher)
			world.start(1)
			guest := world.guest()
			_, err := world.setup(guest)
			if !errors.Is(err, ErrProgramImportPackage) || strings.Contains(err.Error(), "said") {
				t.Fatal(err)
			}
			if code, why := importSetupFailure(&ProgramImportReference{Fields: &protocol.ImportFields{Harness: "claude"}}, "setup", err); code != "setup" ||
				why != "Claude Code could not be downloaded, or was not the version this release names." {
				t.Error(code, why)
			}
			if len(world.setups) != 0 || len(world.refusedHolding) != 0 || len(world.scratchFiles()) != 0 || 1 < len(world.publisher.asked()) {
				t.Error(len(world.setups), world.refusedHolding, world.scratchFiles(), world.publisher.asked())
			}
			if strings.Contains(name, "a private") || strings.Contains(name, "among") || strings.Contains(name, "no address") {
				if asked := world.publisher.asked(); len(asked) != 0 {
					t.Error("it was dialed", asked)
				}
			}
			if err := world.install(guest); !errors.Is(err, ErrProgramImportChanged) || world.agents != 0 {
				t.Error("it was installed", err)
			}
		})
	}
}

// A pinned package that is not a program of its harness's name among plain files is not laid down.
func TestProgramImportRoomRefusesAPackageOfLinks(t *testing.T) {
	for name, entries := range map[string][]tar.Header{
		"a link":     {{Name: "package/claude", Mode: 0o755}, {Name: "package/more", Typeflag: tar.TypeSymlink, Linkname: "/home/agent"}},
		"no program": {{Name: "package/package.json", Mode: 0o644}},
		"a way out":  {{Name: "package/claude", Mode: 0o755}, {Name: "package/../../../bin/claude", Mode: 0o755}},
	} {
		t.Run(name, func(t *testing.T) {
			world := newImportRoomsTestWorld(t)
			world.publisher.publish(entries)
			guest := world.guest()
			if _, err := world.setup(guest); err != nil {
				t.Fatal(err)
			}
			if err := world.install(guest); !errors.Is(err, ErrProgramImportPackage) {
				t.Fatal(err)
			}
			if slices.ContainsFunc(world.ran, func(ran string) bool { return strings.Contains(ran, "ur install") }) || len(world.refusedHolding) != 0 || len(world.scratchFiles()) != 0 {
				t.Error("it went on", world.ran, world.refusedHolding, world.scratchFiles())
			}
		})
	}
}

// Each row of the release names a package that a room takes, and a program that the gateway takes for that harness. A
// row that leads elsewhere is refused, whoever sends it.
func TestProgramImportPackages(t *testing.T) {
	limit := DefaultProgramImportPackageSettings().MaxByteCount
	names := DefaultGatewaySettings().HarnessProcessNames
	for _, harness := range []string{"claude", "codex"} {
		row := programImportPackageOf(harness)
		if !row.valid(limit) || row.Harness != harness {
			t.Fatalf("%s has the row %+v", harness, row)
		}
		address, err := url.Parse(row.Address)
		if err != nil || !importPublicHost(address.Host, false) || !strings.Contains(path.Base(address.Path), row.Version) {
			t.Errorf("%s comes from %q", harness, row.Address)
		}
		if !gatewayHarnessNameMatches(names[harness], path.Base(row.Program)) {
			t.Errorf("the gateway doesn't know %s's program %q", harness, row.Program)
		}
		if notice := row.notice(); !strings.HasPrefix(notice, "Setup downloads "+programImportHarnessNames[harness]+" "+row.Version+" from "+address.Host+", ") || !strings.HasSuffix(notice, " MB.") {
			t.Errorf("the review says %q", notice)
		}
		for name, change := range map[string]func(*programImportPackage){
			"another host":  func(row *programImportPackage) { row.Address = "https://files.mirror.example/claude.tgz" },
			"a host's port": func(row *programImportPackage) { row.Address = strings.Replace(row.Address, ".org/", ".org:8443/", 1) },
			"no TLS":        func(row *programImportPackage) { row.Address = strings.Replace(row.Address, "https:", "http:", 1) },
			"a query":       func(row *programImportPackage) { row.Address += "?said=.tgz" },
			"a user": func(row *programImportPackage) {
				row.Address = strings.Replace(row.Address, "https://", "https://said@", 1)
			},
			"half a digest":   func(row *programImportPackage) { row.Integrity = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
			"too much":        func(row *programImportPackage) { row.ByteCount = limit + 1 },
			"nothing":         func(row *programImportPackage) { row.ByteCount = 0 },
			"no version":      func(row *programImportPackage) { row.Version = "" },
			"another harness": func(row *programImportPackage) { row.Harness = "grok" },
			"a way out":       func(row *programImportPackage) { row.Program = "../" + row.Harness },
			"another program": func(row *programImportPackage) { row.Program = "bin/sh" },
			"the whole tar":   func(row *programImportPackage) { row.Folder = "." },
		} {
			changed := *row
			if change(&changed); changed.valid(limit) {
				t.Errorf("%s: a room takes %+v", name, changed)
			}
		}
	}
	if (*programImportPackage)(nil).valid(limit) || programImportPackageOf("grok") != nil {
		t.Error("a harness that no room runs yet has a package")
	}
}

// The review names the download and its host before Get.
func TestProgramImportReviewNamesTheDownload(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	for _, harness := range []string{"claude", "codex"} {
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: harness})
		if err != nil {
			t.Fatal(err)
		}
		if notice := programImportPackageOf(harness).notice(); !slices.Contains(review.Notices, notice) {
			t.Errorf("the review on %s lacks %q: %q", harness, notice, review.Notices)
		}
	}
}

// The enclave's daemon ends in the middle of a setup and begins again over the same disk: the half-set-up files are
// never set up again, restored or installed, and no container starts over them.
func TestProgramImportRoomBeganAgainInTheMiddle(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	started, held, ended := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	world.programs["./setup.sh"] = func(root string, spec *EnclaveContainerExec) int {
		err := os.WriteFile(filepath.Join(root, "home/agent/half"), []byte("half"), 0o600)
		close(started)
		<-held
		return boolCode(err == nil)
	}
	guest := world.guest()
	go func() {
		_, err := world.setup(guest)
		ended <- err
	}()
	<-started
	defer func() {
		close(held)
		<-ended
	}()

	world.host(1)
	asked := len(world.publisher.asked())
	pack, executable := importRoomsTestPack()
	archive := &bytes.Buffer{}
	if err := programImportPackArchive(pack, executable, archive); err != nil {
		t.Fatal(err)
	}
	if err := world.rooms.call(world.ctx, world.target, programImportOpSetup, &programImportSetupArgs{Script: "./setup.sh", Package: world.publisher.row}, archive, nil, 0, &programImportSetupResult{}); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a half-set-up disk was set up again", err)
	}
	if len(world.setups) != 1 || world.agents != 0 || len(world.publisher.asked()) != asked || world.text("home/agent/half") != "half" {
		t.Error("something ran over it", len(world.setups), world.agents, world.publisher.asked())
	}
	start := &programImportRoomStart{Name: "sketch", Harness: "claude", Model: "engy-kimi-3-high", Workspace: programImportWorkspace}
	if err := world.rooms.call(world.ctx, world.target, programImportOpInstall, &programImportInstallArgs{Start: start}, nil, nil, 0, &struct{}{}); !errors.Is(err, ErrProgramImportChanged) {
		t.Error("it was installed", err)
	}
	observed := &programImportRoomObservation{}
	if err := world.rooms.call(world.ctx, world.target, programImportOpObserve, struct{}{}, nil, nil, 0, observed); err != nil || observed.Phase != programImportRoomFailed {
		t.Error("the room reads", observed.Phase, err)
	}
}

// A setup whose container left a process behind is a failed one: the agents' container never starts beside it.
func TestProgramImportRoomSetupLeavesAProcessBehind(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.left = fmt.Errorf("%w: a process of its scope is still there", ErrEnclaveContainerLeft)
	guest := world.guest()
	if _, err := world.setup(guest); !errors.Is(err, ErrProgramImportSetupFailed) {
		t.Fatal("a setup that did not end passed", err)
	}
	if err := world.install(guest); !errors.Is(err, ErrProgramImportChanged) {
		t.Error("it was installed", err)
	}
	if world.agents != 0 || world.setups[0].stops != 1 || len(world.scratchFiles()) != 0 {
		t.Error("the room went on beside it", world.agents, world.setups[0].stops, world.scratchFiles())
	}
}
