// A computer's system bus with polkit on it, for a test container that has neither: as much of both as ur, its root
// helper ur-unlock and polkit's terminal agent use of them (cli/unlock_linux.go, cli/ur-unlock, cli/unlock_terminal_linux.go).
// ur and ur-unlock are the released ones there, with the files the packages install; the bus, polkit and pkttyagent are
// this file's. sidecartest/conformance/attachedlive runs the same programs with the real ones.
//
// What it keeps of the real ones, since the programs rest on it:
//
//	the peer    who a program is, its user and process, is what the kernel says of its socket, never what it says
//	the helper  the service's own file says what starts it; root alone may own its name, and Ask is all anyone may call
//	polkit      only root asks it, and for whoever the bus says the subject is; an action and its words are the installed
//	            policy file's, and one that asks for anything but the person's own password is refused
//	the prompt  is shown by an agent that the subject's own user registered for the subject's process, on that agent's
//	            terminal. With none, nobody is asked and the answer says so
//	a yes       only after the account's real password (the system's unix_chkpwd compares it), once for each ask
//	an end      a subject or an asker that leaves the bus takes its prompt with it
//
// Agents speak to it over a socket of its own, in lines of JSON, where the real ones use the bus and a helper that is
// setuid root.

package computer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The names of the bus and of polkit, whose errors and calls the programs know.
const (
	systemBusName  = "org.freedesktop.DBus"
	systemBusError = systemBusName + ".Error."
	polkitName     = "org.freedesktop.PolicyKit1"
	polkitError    = polkitName + ".Error."
	// The bus itself, and polkit, which runs in it as root.
	systemBusOwn = ":1.0"
	// AllowUserInteraction of CheckAuthorization's flags.
	polkitInteraction uint32 = 1
)

// Where the packages put what the bus and polkit read, and the program that compares an account's password.
type SystemBusSettings struct {
	// The services that the bus starts, *.service, and polkit's actions, *.policy.
	ServicesPath string
	ActionsPath  string
	// Linux-PAM's own helper: it takes a user's name and, on its input, the password.
	CheckPasswordPath string
	// How long a started service has to take its name, as dbus-daemon's own limit.
	StartTimeout time.Duration
}

func DefaultSystemBusSettings() *SystemBusSettings {
	return &SystemBusSettings{
		ServicesPath:      "/usr/share/dbus-1/system-services",
		ActionsPath:       "/usr/share/polkit-1/actions",
		CheckPasswordPath: "/usr/sbin/unix_chkpwd",
		StartTimeout:      25 * time.Second,
	}
}

// The bus, polkit on it and polkit's agents. It serves until Close.
type SystemBus struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *SystemBusSettings
	bus      net.Listener
	agents   net.Listener
	log      *log.Logger

	stateLock sync.Mutex
	made      int
	// by the name the bus gave each, ":1.7"
	peers map[string]*busPeer
	// who has a service's name
	owners map[string]*busPeer
	// closed and made again when a service takes its name
	owned chan struct{}
	// the terminal agents, by the process each is for
	processAgents map[int]*busAgent
	// the prompts that an asker may take back, by the asker's name on the bus and its own word for the prompt
	askPrompts map[string]context.CancelFunc
}

// A program on the bus.
type busPeer struct {
	ctx     context.Context
	conn    net.Conn
	name    string
	user    uint32
	process int

	writeLock sync.Mutex
	// of the bus's own messages to it
	serial uint32
}

// Serves programs on the bus's socket and polkit's agents on theirs.
func ServeSystemBus(bus net.Listener, agents net.Listener, log *log.Logger, settings *SystemBusSettings) *SystemBus {
	ctx, cancel := context.WithCancel(context.Background())
	self := &SystemBus{
		ctx: ctx, cancel: cancel, settings: settings, bus: bus, agents: agents, log: log,
		peers: map[string]*busPeer{}, owners: map[string]*busPeer{}, owned: make(chan struct{}),
		processAgents: map[int]*busAgent{}, askPrompts: map[string]context.CancelFunc{},
	}
	for listener, serve := range map[net.Listener]func(conn net.Conn, credentials *unix.Ucred) error{bus: self.servePeer, agents: self.serveAgent} {
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					credentials, err := peerCredentials(conn)
					if err == nil {
						err = serve(conn, credentials)
					}
					if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.ECONNRESET) && ctx.Err() == nil {
						log.Printf("a connection ended: %v", err)
					}
				}()
			}
		}()
	}
	return self
}

// Ends every connection and what the bus started.
func (self *SystemBus) Close() error {
	self.cancel()
	return errors.Join(self.bus.Close(), self.agents.Close())
}

// Who is at the other end of a socket, as the kernel says.
func peerCredentials(conn net.Conn) (*unix.Ucred, error) {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var credentials *unix.Ucred
	var readErr error
	err = raw.Control(func(fd uintptr) {
		credentials, readErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return credentials, errors.Join(err, readErr)
}

func (self *SystemBus) servePeer(conn net.Conn, credentials *unix.Ucred) error {
	in := bufio.NewReader(conn)
	own := strconv.Itoa(int(credentials.Uid))
	if err := busAuth(in, conn, func(user string) bool { return user == "" || user == own }); err != nil {
		return err
	}
	hello, err := readBusMessage(in)
	if err != nil {
		return err
	}
	if hello.destination != systemBusName || hello.member != "Hello" {
		return fmt.Errorf("a program's first call is %s, not Hello", hello.member)
	}
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	peer := &busPeer{ctx: ctx, conn: conn, user: credentials.Uid, process: int(credentials.Pid)}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.made += 1
		peer.name = fmt.Sprintf(":1.%d", self.made)
		self.peers[peer.name] = peer
	}()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.peers, peer.name)
		maps.DeleteFunc(self.owners, func(_ string, owner *busPeer) bool { return owner == peer })
	}()
	if err := peer.answer(hello, systemBusName, "s", peer.name); err != nil {
		return err
	}
	for {
		message, err := readBusMessage(in)
		if err != nil {
			return err
		}
		message.sender = peer.name
		switch {
		case message.kind == busCall && message.destination == systemBusName:
			go self.callBus(peer, message)
		case message.kind == busCall && (message.destination == polkitName || message.destination == systemBusOwn):
			go self.callPolkit(peer, message)
		case message.destination != "":
			self.pass(peer, message)
		}
	}
}

// The peer with a name the bus gave, or with a service's.
func (self *SystemBus) peer(name string) *busPeer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if owner := self.owners[name]; owner != nil {
		return owner
	}
	return self.peers[name]
}

// Hands a message on to the program it names. The helper's own bus policy lets Ask alone be called.
func (self *SystemBus) pass(peer *busPeer, message *busMessage) {
	to := self.peer(message.destination)
	if message.kind == busCall {
		if to == nil {
			peer.refuse(message, systemBusName, systemBusError+"ServiceUnknown", "The name "+message.destination+" was not provided by any .service files")
			return
		}
		service := self.serviceOf(to)
		if service == "" || message.path != "/"+strings.ReplaceAll(service, ".", "/") || message.interfaceName != service || message.member != "Ask" {
			self.log.Printf("refused %s's call of %s.%s at %s", peer.name, message.interfaceName, message.member, message.path)
			peer.refuse(message, systemBusName, systemBusError+"AccessDenied", "Rejected send message")
			return
		}
	}
	if to != nil {
		to.send(message.encode(message.serial))
	}
}

// The service's name that a program has, or nothing.
func (self *SystemBus) serviceOf(peer *busPeer) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for name, owner := range self.owners {
		if owner == peer {
			return name
		}
	}
	return ""
}

func (self *busPeer) send(data []byte) error {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	_, err := self.conn.Write(data)
	return err
}

// A message of the bus's or of polkit's to a program.
func (self *busPeer) reply(call *busMessage, reply *busMessage) error {
	if call.flags&busNoReply != 0 {
		return nil
	}
	reply.replySerial, reply.destination = call.serial, self.name
	self.writeLock.Lock()
	self.serial += 1
	data := reply.encode(self.serial)
	self.writeLock.Unlock()
	return self.send(data)
}

func (self *busPeer) answer(call *busMessage, sender string, signature string, body ...any) error {
	return self.reply(call, &busMessage{kind: busReturn, sender: sender, signature: signature, body: body})
}

func (self *busPeer) refuse(call *busMessage, sender string, name string, words string) error {
	return self.reply(call, &busMessage{kind: busError, sender: sender, errorName: name, signature: "s", body: []any{words}})
}

// A call of the bus's own.
func (self *SystemBus) callBus(peer *busPeer, call *busMessage) {
	noOwner := func(name string) {
		peer.refuse(call, systemBusName, systemBusError+"NameHasNoOwner", "Could not get the owner of "+name+": no such name")
	}
	switch name := call.member + "(" + call.signature + ")"; name {
	case "RequestName(su)":
		self.requestName(peer, call, call.body[0].(string))
	case "GetNameOwner(s)":
		if asked := call.body[0].(string); asked == polkitName {
			peer.answer(call, systemBusName, "s", systemBusOwn)
		} else if owner := self.peer(asked); owner != nil {
			peer.answer(call, systemBusName, "s", owner.name)
		} else {
			noOwner(asked)
		}
	case "NameHasOwner(s)":
		asked := call.body[0].(string)
		peer.answer(call, systemBusName, "b", asked == systemBusName || asked == polkitName || self.peer(asked) != nil)
	case "ListActivatableNames()":
		names := []any{systemBusName}
		for _, service := range self.services() {
			names = append(names, service.name)
		}
		peer.answer(call, systemBusName, "as", names)
	case "StartServiceByName(su)":
		self.startService(peer, call, call.body[0].(string))
	case "GetConnectionUnixUser(s)", "GetConnectionUnixProcessID(s)":
		asked := self.peer(call.body[0].(string))
		if asked == nil {
			noOwner(call.body[0].(string))
			return
		}
		value := asked.user
		if call.member == "GetConnectionUnixProcessID" {
			value = uint32(asked.process)
		}
		peer.answer(call, systemBusName, "u", value)
	case "AddMatch(s)", "RemoveMatch(s)":
		// nothing here sends a signal
		peer.answer(call, systemBusName, "")
	default:
		self.log.Printf("the bus has no %s", name)
		peer.refuse(call, systemBusName, systemBusError+"UnknownMethod", "the test's bus has no "+name)
	}
}

// Gives a service its name: to root, and to the first that asks.
func (self *SystemBus) requestName(peer *busPeer, call *busMessage, name string) {
	const (
		primaryOwner = uint32(1)
		exists       = uint32(3)
		alreadyOwner = uint32(4)
	)
	known := slices.ContainsFunc(self.services(), func(service *busService) bool { return service.name == name })
	if peer.user != 0 || !known {
		self.log.Printf("refused the name %s to user %d", name, peer.user)
		peer.refuse(call, systemBusName, systemBusError+"AccessDenied", "Connection is not allowed to own the service "+name)
		return
	}
	answer := func() uint32 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch self.owners[name] {
		case nil:
			self.owners[name] = peer
			close(self.owned)
			self.owned = make(chan struct{})
			return primaryOwner
		case peer:
			return alreadyOwner
		}
		return exists
	}()
	peer.answer(call, systemBusName, "u", answer)
}

// A service that the bus can start.
type busService struct {
	name    string
	command []string
}

// The services by their files, as the packages install them.
func (self *SystemBus) services() []*busService {
	services := []*busService{}
	files, _ := filepath.Glob(filepath.Join(self.settings.ServicesPath, "*.service"))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			self.log.Printf("a service's file: %v", err)
			continue
		}
		service := &busService{}
		for line := range strings.Lines(string(data)) {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch key {
			case "Name":
				service.name = value
			case "Exec":
				service.command = strings.Fields(value)
			}
		}
		if service.name != "" && len(service.command) != 0 {
			services = append(services, service)
		}
	}
	return services
}

// Starts a service as root, and answers once it has its name.
func (self *SystemBus) startService(peer *busPeer, call *busMessage, name string) {
	const (
		started = uint32(1)
		running = uint32(2)
	)
	services := self.services()
	at := slices.IndexFunc(services, func(service *busService) bool { return service.name == name })
	if at < 0 {
		peer.refuse(call, systemBusName, systemBusError+"ServiceUnknown", "The name "+name+" was not provided by any .service files")
		return
	}
	hasOwner := func() (bool, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.owners[name] != nil, self.owned
	}
	if has, _ := hasOwner(); has {
		peer.answer(call, systemBusName, "u", running)
		return
	}
	command := exec.CommandContext(self.ctx, services[at].command[0], services[at].command[1:]...)
	said := &bytes.Buffer{}
	command.Env, command.Dir, command.Stdout, command.Stderr = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, "/", said, said
	if err := command.Start(); err != nil {
		self.log.Printf("%s did not start: %v", name, err)
		peer.refuse(call, systemBusName, systemBusError+"Spawn.ExecFailed", "Failed to execute program "+name)
		return
	}
	self.log.Printf("started %s, process %d", name, command.Process.Pid)
	ended := make(chan struct{})
	go func() {
		err := command.Wait()
		self.log.Printf("%s ended: %v %s", name, err, strings.TrimSpace(said.String()))
		close(ended)
	}()
	timeout := time.After(self.settings.StartTimeout)
	for {
		has, owned := hasOwner()
		if has {
			peer.answer(call, systemBusName, "u", started)
			return
		}
		select {
		case <-owned:
		case <-ended:
			// another one that was starting may have the name
			if has, _ := hasOwner(); has {
				continue
			}
			peer.refuse(call, systemBusName, systemBusError+"Spawn.ChildExited", "Process "+services[at].command[0]+" exited")
			return
		case <-timeout:
			peer.refuse(call, systemBusName, systemBusError+"TimedOut", "Failed to activate service "+name+": timed out")
			return
		case <-peer.ctx.Done():
			return
		}
	}
}

// A call of polkit's.
func (self *SystemBus) callPolkit(peer *busPeer, call *busMessage) {
	switch name := call.member + "(" + call.signature + ")"; name {
	case "CheckAuthorization((sa{sv})sa{ss}us)":
		if peer.user != 0 {
			peer.refuse(call, systemBusOwn, polkitError+"NotAuthorized", "Only trusted callers can use CheckAuthorization() for subjects belonging to other identities")
			return
		}
		subject := call.body[0].([]any)
		subjectName := ""
		for _, entry := range subject[1].([]any) {
			if pair := entry.([]any); pair[0] == "name" {
				subjectName, _ = pair[1].(busVariant).value.(string)
			}
		}
		if subject[0] != "system-bus-name" {
			peer.refuse(call, systemBusOwn, polkitError+"Failed", "the test's polkit asks for a program on the bus alone")
			return
		}
		authorized, challenge, err := self.check(peer, subjectName, call.body[1].(string), busStrings(call.body[2]), call.body[3].(uint32), call.body[4].(string))
		if err != nil {
			self.log.Printf("polkit: %v", err)
			peer.refuse(call, systemBusOwn, polkitError+"Failed", err.Error())
			return
		}
		peer.answer(call, systemBusOwn, "(bba{ss})", []any{authorized, challenge, []any{}})
	case "CancelCheckAuthorization(s)":
		self.stateLock.Lock()
		cancel := self.askPrompts[peer.name+" "+call.body[0].(string)]
		self.stateLock.Unlock()
		if cancel != nil {
			cancel()
		}
		peer.answer(call, systemBusOwn, "")
	default:
		self.log.Printf("polkit has no %s", name)
		peer.refuse(call, systemBusOwn, systemBusError+"UnknownMethod", "the test's polkit has no "+name)
	}
}

// Whether the subject may do the action now, and whether the person has to be asked for it. With interaction they are.
func (self *SystemBus) check(asker *busPeer, subjectName string, action string, details map[string]string, flags uint32, id string) (authorized bool, challenge bool, err error) {
	subject := self.peer(subjectName)
	if subject == nil {
		return false, false, fmt.Errorf("no program on the bus is %s", subjectName)
	}
	message, err := self.action(action)
	if err != nil {
		return false, false, err
	}
	if subject.user == 0 {
		return true, false, nil
	}
	if flags&polkitInteraction == 0 {
		return false, true, nil
	}
	self.stateLock.Lock()
	agent := self.processAgents[subject.process]
	self.stateLock.Unlock()
	if agent == nil {
		self.log.Printf("%s of process %d: no agent to ask with", action, subject.process)
		return false, true, nil
	}
	for key, value := range details {
		message = strings.ReplaceAll(message, "$("+key+")", value)
	}
	if left := polkitDetail.FindString(message); left != "" {
		return false, false, fmt.Errorf("%s names %s, which the helper did not give", action, left)
	}
	ctx, cancel := context.WithCancel(asker.ctx)
	defer cancel()
	defer context.AfterFunc(subject.ctx, cancel)()
	if id != "" {
		key := asker.name + " " + id
		self.stateLock.Lock()
		self.askPrompts[key] = cancel
		self.stateLock.Unlock()
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.askPrompts, key)
		}()
	}
	passed, err := agent.ask(ctx, action, message)
	self.log.Printf("%s of process %d: %q: passed %t, %v", action, subject.process, message, passed, err)
	// one that was not answered is a no, as polkit's own
	return passed, false, nil
}

// What a message has in the place of one of the asker's words.
var polkitDetail = regexp.MustCompile(`\$\([^)]*\)`)

// The message of an installed action, each of whose defaults has to ask for the person's own password.
func (self *SystemBus) action(id string) (string, error) {
	files, _ := filepath.Glob(filepath.Join(self.settings.ActionsPath, "*.policy"))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		policy := struct {
			Actions []struct {
				Id       string `xml:"id,attr"`
				Message  string `xml:"message"`
				Any      string `xml:"defaults>allow_any"`
				Inactive string `xml:"defaults>allow_inactive"`
				Active   string `xml:"defaults>allow_active"`
			} `xml:"action"`
		}{}
		if err := xml.Unmarshal(data, &policy); err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		for _, action := range policy.Actions {
			if action.Id != id {
				continue
			}
			for _, implicit := range []string{action.Any, action.Inactive, action.Active} {
				if implicit != "auth_self" {
					return "", fmt.Errorf("%s asks for %q, and the test's polkit knows auth_self alone", id, implicit)
				}
			}
			return action.Message, nil
		}
	}
	return "", fmt.Errorf("Action %s is not registered", id)
}

// A line between an agent and polkit.
type busAgentLine struct {
	// The agent's first: the process whose prompts it shows. polkit's answer has neither a prompt nor a refusal.
	Process int    `json:"process,omitempty"`
	Refused string `json:"refused,omitempty"`
	// A prompt, its action, words and account; Cancel takes it back.
	Prompt  int    `json:"prompt,omitempty"`
	Action  string `json:"action,omitempty"`
	Message string `json:"message,omitempty"`
	User    string `json:"user,omitempty"`
	Cancel  bool   `json:"cancel,omitempty"`
	// What the person typed, and whether it was their password.
	Password *string `json:"password,omitempty"`
	Passed   *bool   `json:"passed,omitempty"`
}

// polkit's side of an agent.
type busAgent struct {
	user  string
	check func(password string) (bool, error)

	// one prompt at a time, as a terminal shows them
	promptLock sync.Mutex
	prompt     int
	out        *json.Encoder
	lines      chan *busAgentLine
	ended      chan struct{}
}

func (self *SystemBus) serveAgent(conn net.Conn, credentials *unix.Ucred) error {
	in, out := json.NewDecoder(conn), json.NewEncoder(conn)
	first := &busAgentLine{}
	if err := in.Decode(first); err != nil {
		return err
	}
	account, err := user.LookupId(strconv.Itoa(int(credentials.Uid)))
	if err != nil {
		return err
	}
	owner := unix.Stat_t{}
	if err := unix.Stat(fmt.Sprintf("/proc/%d", first.Process), &owner); err != nil || credentials.Uid != 0 && owner.Uid != credentials.Uid {
		return out.Encode(&busAgentLine{Refused: "the process is another user's, or none"})
	}
	agent := &busAgent{user: account.Username, out: out, lines: make(chan *busAgentLine), ended: make(chan struct{})}
	agent.check = func(password string) (bool, error) { return self.checkPassword(account.Username, password) }
	defer close(agent.ended)
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.processAgents[first.Process] != nil {
			return true
		}
		self.processAgents[first.Process] = agent
		return false
	}()
	if taken {
		return out.Encode(&busAgentLine{Refused: "An authentication agent already exists for the given subject"})
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.processAgents, first.Process)
	}()
	if err := out.Encode(&busAgentLine{}); err != nil {
		return err
	}
	for {
		line := &busAgentLine{}
		if err := in.Decode(line); err != nil {
			return err
		}
		select {
		case agent.lines <- line:
		case <-self.ctx.Done():
			return nil
		}
	}
}

// Shows the prompt and takes one answer to it. False without an error is a wrong password.
func (self *busAgent) ask(ctx context.Context, action string, message string) (bool, error) {
	self.promptLock.Lock()
	defer self.promptLock.Unlock()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	self.prompt += 1
	if err := self.out.Encode(&busAgentLine{Prompt: self.prompt, Action: action, Message: message, User: self.user}); err != nil {
		return false, err
	}
	for {
		select {
		case <-self.ended:
			return false, errors.New("the agent ended")
		case <-ctx.Done():
			return false, errors.Join(ctx.Err(), self.out.Encode(&busAgentLine{Prompt: self.prompt, Cancel: true}))
		case line := <-self.lines:
			if line.Prompt != self.prompt || line.Password == nil {
				// an answer that crossed with the end of the prompt before
				continue
			}
			passed, err := self.check(*line.Password)
			return passed, errors.Join(err, self.out.Encode(&busAgentLine{Prompt: self.prompt, Passed: &passed}))
		}
	}
}

// Whether it is the account's password, by the system's own program for it.
func (self *SystemBus) checkPassword(name string, password string) (bool, error) {
	command := exec.CommandContext(self.ctx, self.settings.CheckPasswordPath, name, "nonull")
	command.Env, command.Stdin = []string{}, strings.NewReader(password+"\x00")
	err := command.Run()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return false, nil
	}
	return err == nil, err
}

// polkit's terminal agent: shows the prompts for a process on this terminal until ctx or the bus ends. ready is called
// once polkit knows it.
func RunTerminalAgent(ctx context.Context, socket string, process int, ready func()) error {
	// one that a deadline ends the reading of
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer terminal.Close()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	in, out := json.NewDecoder(conn), json.NewEncoder(conn)
	if err := out.Encode(&busAgentLine{Process: process}); err != nil {
		return err
	}
	first := &busAgentLine{}
	if err := in.Decode(first); err != nil {
		return err
	}
	if first.Refused != "" {
		return errors.New(first.Refused)
	}
	ready()
	typed := bufio.NewReader(terminal)
	for {
		line := &busAgentLine{}
		if err := in.Decode(line); err != nil {
			return err
		}
		if line.Message == "" {
			continue
		}
		fmt.Fprintf(terminal, "==== AUTHENTICATING FOR %s ====\n%s\nAuthenticating as: %s\n", line.Action, line.Message, line.User)
		// what polkit says while the person types: that the prompt is over
		next := make(chan *busAgentLine, 1)
		go func() {
			defer close(next)
			line := &busAgentLine{}
			if in.Decode(line) == nil {
				next <- line
			}
			terminal.SetReadDeadline(time.Now())
		}()
		password, err := askWithoutEcho(terminal, typed, "Password: ")
		if err == nil {
			err = out.Encode(&busAgentLine{Prompt: line.Prompt, Password: &password})
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			// the terminal is gone, and polkit learns it by the agent's end
			conn.Close()
		}
		result := <-next
		terminal.SetReadDeadline(time.Time{})
		switch {
		case result == nil:
			return errors.Join(err, errors.New("polkit ended"))
		case result.Cancel:
			fmt.Fprint(terminal, "\n==== AUTHENTICATION CANCELED ====\n")
		case result.Passed != nil && *result.Passed:
			fmt.Fprint(terminal, "==== AUTHENTICATION COMPLETE ====\n")
		default:
			fmt.Fprint(terminal, "==== AUTHENTICATION FAILED ====\n")
		}
	}
}

// A line that the person types after the prompt, which the terminal does not show.
func askWithoutEcho(terminal *os.File, typed *bufio.Reader, prompt string) (string, error) {
	raw, err := terminal.SyscallConn()
	if err != nil {
		return "", err
	}
	var before unix.Termios
	set := func(change func(settings *unix.Termios)) error {
		var setErr error
		err := raw.Control(func(fd uintptr) {
			settings := before
			change(&settings)
			setErr = unix.IoctlSetTermios(int(fd), unix.TCSETS, &settings)
		})
		return errors.Join(err, setErr)
	}
	var getErr error
	err = raw.Control(func(fd uintptr) {
		var settings *unix.Termios
		if settings, getErr = unix.IoctlGetTermios(int(fd), unix.TCGETS); getErr == nil {
			before = *settings
		}
	})
	if err := errors.Join(err, getErr); err != nil {
		return "", err
	}
	if err := set(func(settings *unix.Termios) { settings.Lflag &^= unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHONL }); err != nil {
		return "", err
	}
	defer set(func(*unix.Termios) {})
	fmt.Fprint(terminal, prompt)
	line, err := typed.ReadString('\n')
	if err != nil {
		return "", err
	}
	fmt.Fprintln(terminal)
	return strings.TrimRight(line, "\r\n"), nil
}
