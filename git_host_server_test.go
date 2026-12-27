//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A key for tests, made anew.
func newTestGitHostKey(t testing.TB) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// The pin of a key.
func testGitHostPin(key ssh.PublicKey) GitHostKeyPin {
	return GitHostKeyPin{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
}

// A git host of our own on a free port of this machine: a real SSH handshake before the system git's own upload-pack
// and receive-pack, over the bare repositories in root. It notes everything a client does, in order: "dial <host>:
// <port>", "offer <key>", "exec <command>", and anything else asked of it by name.
type testGitHostServer struct {
	t       *testing.T
	root    string
	hostKey ssh.Signer
	// what runs once the program is started, and before it reads, given its command
	onProgram func(command string)
	// runs in place of a push's answer, once the program has done its work and wants to say so: the answer isn't sent
	onAnswer func()
	// what runs on a client's connection once it is signed in
	onClient func(conn *ssh.ServerConn)
	// what the program says on its error output
	words string
	// the host takes no wish for git's version 2, as an SSH server of one's own doesn't unless told to
	oldProtocol bool

	listener net.Listener
	workers  sync.WaitGroup
	clients  sync.WaitGroup

	stateLock sync.Mutex
	// each key's fingerprint, with the paths it opens
	keyPaths map[string][]string
	events   []string
	conns    []net.Conn
}

func newTestGitHostServer(t *testing.T) *testGitHostServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	self := &testGitHostServer{t: t, root: t.TempDir(), hostKey: newTestGitHostKey(t), listener: listener, keyPaths: map[string][]string{}}
	self.workers.Add(1)
	go func() {
		defer self.workers.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			self.stateLock.Lock()
			self.conns = append(self.conns, conn)
			self.stateLock.Unlock()
			self.workers.Add(1)
			self.clients.Add(1)
			go func() {
				defer self.workers.Done()
				defer self.clients.Done()
				defer conn.Close()
				self.serve(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		self.stateLock.Lock()
		conns := self.conns
		self.stateLock.Unlock()
		for _, conn := range conns {
			conn.Close()
		}
		self.workers.Wait()
	})
	return self
}

// Lets a key open the repositories at paths.
func (self *testGitHostServer) allow(key ssh.PublicKey, paths ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fingerprint := ssh.FingerprintSHA256(key)
	self.keyPaths[fingerprint] = append(self.keyPaths[fingerprint], paths...)
}

// Makes an empty bare repository at path and answers its directory.
func (self *testGitHostServer) repository(path string) string {
	self.t.Helper()
	dir := filepath.Join(self.root, path)
	gitStock(self.t, self.root, "init", "-q", "--bare", "--initial-branch=main", dir)
	return dir
}

func (self *testGitHostServer) note(event string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
}

// Everything noted so far.
func (self *testGitHostServer) noted() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// Leaves out of noted what it holds so far.
func (self *testGitHostServer) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = nil
}

// Ends every connection made so far.
func (self *testGitHostServer) hangUp() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, conn := range self.conns {
		conn.Close()
	}
}

// Waits until the server is done with every connection made so far, each ended by its client.
func (self *testGitHostServer) settle() {
	self.clients.Wait()
}

// Dials the server, whatever name the client reaches it by.
func (self *testGitHostServer) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	self.note("dial " + net.JoinHostPort(host, strconv.Itoa(port)))
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.listener.Addr().String())
}

func (self *testGitHostServer) serve(netConn net.Conn) {
	// a host takes no SHA-1 signature
	config := &ssh.ServerConfig{PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512}, PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		fingerprint := ssh.FingerprintSHA256(key)
		self.note("offer " + fingerprint)
		self.stateLock.Lock()
		paths, held := self.keyPaths[fingerprint]
		self.stateLock.Unlock()
		if !held {
			return nil, errors.New("not a key of this host")
		}
		return &ssh.Permissions{Extensions: map[string]string{"paths": strings.Join(paths, "\n")}}, nil
	}}
	config.AddHostKey(self.hostKey)
	conn, channels, requests, err := ssh.NewServerConn(netConn, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		for request := range requests {
			self.note("asked " + request.Type)
			if request.WantReply {
				request.Reply(false, nil)
			}
		}
	}()
	if self.onClient != nil {
		self.onClient(conn)
	}
	sessions := sync.WaitGroup{}
	defer sessions.Wait()
	for opened := range channels {
		if opened.ChannelType() != "session" {
			self.note("opened " + opened.ChannelType())
			opened.Reject(ssh.UnknownChannelType, "")
			continue
		}
		channel, channelRequests, err := opened.Accept()
		if err != nil {
			return
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			defer channel.Close()
			self.serveSession(channel, channelRequests, strings.Split(conn.Permissions.Extensions["paths"], "\n"))
		}()
	}
}

func (self *testGitHostServer) serveSession(channel ssh.Channel, requests <-chan *ssh.Request, paths []string) {
	environment := []string{}
	for request := range requests {
		if variable := (struct{ Name, Value string }{}); request.Type == "env" && ssh.Unmarshal(request.Payload, &variable) == nil &&
			variable.Name == "GIT_PROTOCOL" && variable.Value == "version=2" {
			if !self.oldProtocol {
				environment = append(environment, "GIT_PROTOCOL=version=2")
			}
			continue
		}
		if request.Type != "exec" {
			self.note("asked " + request.Type)
			request.Reply(false, nil)
			continue
		}
		payload := &struct{ Command string }{}
		if err := ssh.Unmarshal(request.Payload, payload); err != nil {
			return
		}
		self.note("exec " + payload.Command)
		program, quoted, _ := strings.Cut(payload.Command, " ")
		path := strings.TrimPrefix(strings.Trim(quoted, "'"), "/")
		if !slices.Contains(paths, path) {
			request.Reply(true, nil)
			io.WriteString(channel.Stderr(), "no such repository")
			channel.SendRequest("exit-status", false, ssh.Marshal(&struct{ Status uint32 }{Status: 1}))
			return
		}
		request.Reply(true, nil)
		io.WriteString(channel.Stderr(), self.words)
		if self.onProgram != nil {
			self.onProgram(payload.Command)
		}
		command := exec.Command("git", strings.TrimPrefix(program, "git-"), filepath.Join(self.root, path))
		command.Env = []string{"HOME=" + self.root, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
		command.Env = append(command.Env, environment...)
		command.Stdout, command.Stderr = channel, channel.Stderr()
		if self.onAnswer != nil && program == string(gitHostReceivePack) {
			command.Stdout = &testGitHostAnswerWriter{writer: channel, onAnswer: self.onAnswer}
		}
		stdin, err := command.StdinPipe()
		if err != nil {
			return
		}
		if err := command.Start(); err != nil {
			return
		}
		go func() {
			io.Copy(stdin, channel)
			stdin.Close()
		}()
		status := uint32(0)
		if err := command.Wait(); err != nil {
			status = 1
		}
		channel.CloseWrite()
		channel.SendRequest("exit-status", false, ssh.Marshal(&struct{ Status uint32 }{Status: status}))
		return
	}
}

// Passes on a program's list of refs, and calls onAnswer in place of what comes after it.
type testGitHostAnswerWriter struct {
	writer   io.Writer
	onAnswer func()
	listed   []byte
	answered bool
}

func (self *testGitHostAnswerWriter) Write(p []byte) (int, error) {
	if bytes.HasSuffix(self.listed, []byte("0000")) {
		if !self.answered {
			self.answered = true
			self.onAnswer()
		}
		return len(p), nil
	}
	self.listed = append(self.listed, p...)
	return self.writer.Write(p)
}

// The person's side of an open: their list, their team's switch and their key, each to fail at will, and what was asked.
type testGitHostAuthority struct {
	access     *GitHostAccess
	accessErr  error
	allowedErr error
	signer     ssh.Signer
	signerErr  error

	stateLock     sync.Mutex
	signerCount   int
	releasedCount int
}

func (self *testGitHostAuthority) Allowed(ctx context.Context) error {
	return self.allowedErr
}

func (self *testGitHostAuthority) Access(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error) {
	return self.access, self.accessErr
}

func (self *testGitHostAuthority) Signer(ctx context.Context, keyId Id) (ssh.Signer, func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signerCount += 1
	if self.signerErr != nil {
		return nil, nil, self.signerErr
	}
	return self.signer, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.releasedCount += 1
	}, nil
}

// How often the key was opened, and how often its use ended.
func (self *testGitHostAuthority) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.signerCount, self.releasedCount
}

// A run in memory.
type testGitHostRun struct {
	tainted   bool
	scheduled bool
	opened    []string
	openErr   error
}

func (self *testGitHostRun) Tainted() bool {
	return self.tainted
}

func (self *testGitHostRun) Scheduled() bool {
	return self.scheduled
}

func (self *testGitHostRun) GitHostOpened(name string) (bool, error) {
	return slices.Contains(self.opened, name), nil
}

func (self *testGitHostRun) OpenGitHost(ctx context.Context, name string) error {
	if self.openErr != nil {
		return self.openErr
	}
	self.tainted = true
	if !slices.Contains(self.opened, name) {
		self.opened = append(self.opened, name)
	}
	return nil
}

// A host, a person whose key opens the repositories at paths there and whose list holds them, and a new run.
type testGitHostWorld struct {
	server    *testGitHostServer
	authority *testGitHostAuthority
	run       *testGitHostRun
	args      *gitHostOpenArgs
}

func newTestGitHostWorld(t *testing.T, paths ...string) *testGitHostWorld {
	t.Helper()
	server := newTestGitHostServer(t)
	hosts := testGitHosts()
	hosts[0].HostKeys = []GitHostKeyPin{testGitHostPin(server.hostKey.PublicKey())}
	authority := &testGitHostAuthority{signer: newTestGitHostKey(t), access: &GitHostAccess{}}
	keyId := NewId()
	for _, path := range paths {
		server.repository(path)
		server.allow(authority.signer.PublicKey(), path)
		authority.access.Repositories = append(authority.access.Repositories, &GitHostRepository{
			Address: GitHostAddress{User: "git", Host: hosts[0].Name, Path: path}, KeyId: keyId,
		})
	}
	run := &testGitHostRun{}
	return &testGitHostWorld{server: server, authority: authority, run: run, args: &gitHostOpenArgs{
		Hosts: hosts, Settings: DefaultGitHostSettings(), Authority: authority, Run: run, Dial: server.dial, Program: gitHostUploadPack,
	}}
}

// Opens address with the world's arguments.
func (self *testGitHostWorld) open(address string) (*gitHostSession, error) {
	args := *self.args
	args.Address = address
	return gitHostOpen(context.Background(), &args)
}
