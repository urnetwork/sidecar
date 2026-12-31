package compat

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/bash"
	shell "github.com/urnetwork/sidecar/bash/compat"
	"github.com/urnetwork/sidecar/curl"
	"github.com/urnetwork/sidecar/urbash"
)

// Where a case starts, with the files of tree.sh around it.
const StartFolder = "/tmp/w"

// The files that every case starts from.
func Tree(ctx context.Context, folder string) (bash.Files, error) {
	settings, now := bash.DefaultSettings(), func() time.Time { return shell.RunTime }
	files := bash.NewTreeFiles(settings, map[string]bash.Files{"tmp": bash.NewMemoryFiles(settings, now)}, now)
	text, err := os.ReadFile(filepath.Join(folder, "tree.sh"))
	if err != nil {
		return nil, err
	}
	if answer := run(ctx, files, "/", string(text), nil); answer.Status != 0 || answer.Stdout != "" || answer.Stderr != "" {
		return nil, errors.New("the tree: " + answer.Stdout + answer.Stderr)
	}
	return files, nil
}

// A clock that stands still, but for what waits: a wait is over at once, and a limit is reached when the server hangs.
type Clock struct {
	stateLock sync.Mutex
	now       time.Time
	timers    []*timer
}

type timer struct {
	at   time.Time
	call func()
}

func NewClock(now time.Time) *Clock { return &Clock{now: now} }

func (self *Clock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *Clock) AfterFunc(wait time.Duration, call func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	made := &timer{at: self.now.Add(wait), call: call}
	self.timers = append(self.timers, made)
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.timers = slices.DeleteFunc(self.timers, func(other *timer) bool { return other == made })
	}
}

func (self *Clock) Sleep(_ context.Context, wait time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(wait)
}

// Goes on to the first limit there is.
func (self *Clock) Next() {
	self.stateLock.Lock()
	if len(self.timers) == 0 {
		self.stateLock.Unlock()
		return
	}
	next := slices.MinFunc(self.timers, func(a *timer, b *timer) int { return a.at.Compare(b.at) })
	self.timers = slices.DeleteFunc(self.timers, func(other *timer) bool { return other == next })
	self.now = next.at
	self.stateLock.Unlock()
	next.call()
}

// The connections of a run, which tell when a client waits for more than it was sent.
type Conns struct {
	stateLock sync.Mutex
	changed   *sync.Cond
	conns     map[string]*countedConn
}

type countedConn struct {
	net.Conn
	conns *Conns
	// How many bytes were read, and that it waits for more.
	byteCount int
	isWaiting bool
}

func NewConns() *Conns {
	made := &Conns{conns: map[string]*countedConn{}}
	made.changed = sync.NewCond(&made.stateLock)
	return made
}

func (self *Conns) add(conn net.Conn) net.Conn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counted := &countedConn{Conn: conn, conns: self}
	self.conns[conn.LocalAddr().String()] = counted
	return counted
}

func (self *countedConn) Read(buffer []byte) (int, error) {
	set := func(count int, isWaiting bool) {
		self.conns.stateLock.Lock()
		defer self.conns.stateLock.Unlock()
		self.byteCount, self.isWaiting = self.byteCount+count, isWaiting
		self.conns.changed.Broadcast()
	}
	set(0, true)
	count, err := self.Conn.Read(buffer)
	set(count, false)
	return count, err
}

// Waits until a client took so many bytes and asks for more.
func (self *Conns) Await(client string, byteCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for conn := self.conns[client]; conn != nil && !(conn.isWaiting && byteCount <= conn.byteCount); {
		self.changed.Wait()
	}
}

// Sends to a server of the cases, whose names and ports are all this computer's.
func Sender(plain net.Listener, secure net.Listener, authority []byte, clock curl.Clock, conns *Conns) curl.Sender {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority)
	return &curl.DialSender{
		Clock: clock, Roots: roots, Now: func() time.Time { return shell.RunTime }, TakesInsecure: true,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if slices.Contains(Hosts, strings.ToLower(host)) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, errors.New("no such host")
		},
		Dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			listener := map[uint16]net.Listener{80: plain, 443: secure}[address.Port()]
			if listener == nil {
				return nil, syscall.ECONNREFUSED
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return conns.add(conn), nil
		},
	}
}

// Runs a script in ur bash whose curl sends with sender.
func Run(ctx context.Context, files bash.Files, script string, sender curl.Sender, clock curl.Clock) *shell.Answer {
	return Plain(run(ctx, files, StartFolder, script, urbash.CurlCommand(&urbash.CurlArgs{Sender: sender, Clock: clock})))
}

func run(ctx context.Context, files bash.Files, folder string, script string, command bash.Command) *shell.Answer {
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	commands := map[string]bash.Command{}
	if command != nil {
		commands["curl"] = command
	}
	status, err := bash.Run(ctx, &bash.Args{Files: files, Dir: folder, Env: shell.Environment, Commands: commands,
		Now: func() time.Time { return shell.RunTime }, Zone: time.UTC, Stdout: stdout, Stderr: stderr}, script)
	if err != nil {
		stderr.WriteString(err.Error() + "\n")
	}
	return &shell.Answer{Stdout: shell.Text(stdout.Bytes()), Stderr: shell.Text(stderr.Bytes()), Status: status}
}

var (
	passingText = regexp.MustCompile(`after \d+ (ms|milliseconds)`)
	partedText  = regexp.MustCompile(`-{24}[0-9A-Za-z]{22}`)
	// Curl's meter: two lines, and one that is written over and over.
	meterHead = regexp.MustCompile(`(?m)^(  % Total .*| +Dload .*)\n`)
	meterLine = regexp.MustCompile(`\r[^\r\n]{78}`)
)

// An answer without what is another in each run: how long something took, and what parts a form. The lines of -v that tell
// of the connection go too, since each curl has its own words there, and the meter, which ours hasn't.
func Plain(answer *shell.Answer) *shell.Answer {
	plain := *answer
	for _, text := range []*string{&plain.Stdout, &plain.Stderr} {
		*text = passingText.ReplaceAllString(*text, "after N $1")
		*text = partedText.ReplaceAllString(*text, "BOUNDARY")
		*text = meterLine.ReplaceAllString(meterHead.ReplaceAllString(*text, ""), "")
		lines := strings.SplitAfter(*text, "\n")
		*text = strings.Join(slices.DeleteFunc(lines, func(line string) bool {
			return strings.HasPrefix(line, "* ") || strings.HasPrefix(line, "{ [") || strings.HasPrefix(line, "} [")
		}), "")
	}
	return &plain
}
