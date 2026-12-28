//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person with two devices, each answering GIT_HOST, their cloud computer that asks them, and a git host. The network
// and the person's yes are real: a device's own signature over the request, held to the signed state.
type testGitHostCloudWorld struct {
	t         *testing.T
	net       *testSpendNet
	enclaveId Id
	clock     *testEnvelopeClock
	host      *testGitHostWorld
	phone     *testGitHostSetupDevice
	laptop    *testGitHostSetupDevice
	servers   map[Id]*gitHostDeviceServer
	key       *GitHostKeyEntry
	cloud     *gitHostCloud

	// the devices that don't answer
	asleep map[Id]bool
	// each answered ask, with the device; every byte that went to the enclave
	asked    []*protocol.GitHostRequest
	askedOf  []Id
	received []byte

	// the person's answers, and the cards they saw
	says  func(kind SidecarActionKind) bool
	cards []string
	// while a card is up, nil for nothing
	onCard func()
	// what the person's yes to an action is turned into before it is used, nil for nothing
	onSpend func(spend *ApprovalSpend)
}

func newTestGitHostCloudWorld(t *testing.T) *testGitHostCloudWorld {
	t.Helper()
	net := newTestSpendNet(t)
	world := newTestDeviceSealWorld(t)
	args := &testDeviceSealDeviceArgs{member: &net.member, consented: true}
	self := &testGitHostCloudWorld{
		t: t, net: net, enclaveId: net.laptop.sidecarId, clock: newTestEnvelopeClock(), host: newTestGitHostWorld(t, "acme/app.git", "acme/private.git"),
		phone: newTestGitHostSetupDevice(t, world, args), laptop: newTestGitHostSetupDevice(t, world, args),
		servers: map[Id]*gitHostDeviceServer{}, asleep: map[Id]bool{}, says: func(SidecarActionKind) bool { return true },
	}
	self.clock.now = time.UnixMilli(net.timeMs)
	settings := DefaultGitHostSettings()
	for _, device := range []*testGitHostSetupDevice{self.phone, self.laptop} {
		device.setup.hosts = self.host.args.Hosts
		self.servers[device.id] = newGitHostDeviceServer(&gitHostDeviceServerArgs{
			Setup: func() (*GitHostSetup, error) { return device.setup, nil },
			Sponsored: func(peerId Id) (Id, SpendState, error) {
				if peerId != self.enclaveId {
					return Id{}, nil, ErrGitHostDevice
				}
				return net.member, net.spendState(false), nil
			},
			Settings: settings, Clock: self.clock, Log: NewNoopLogger(),
		})
	}
	// the phone alone has the key: its keeper hasn't shared it
	self.key = self.phone.makeKey(t, "")
	public, err := self.key.Record.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	self.host.server.allow(public, "acme/app.git", "acme/private.git")
	self.cloud = &gitHostCloud{args: &gitHostCloudArgs{
		Ctx: t.Context(), Hosts: self.host.args.Hosts, Settings: settings, Clock: self.clock,
		Devices: func() ([]Id, error) { return []Id{self.laptop.id, self.phone.id}, nil },
		Ask:     self.ask, Allowed: func(ctx context.Context) error { return nil }, Dial: self.host.server.dial,
	}}
	return self
}

// Carries one ask to a device, as the session between the two does.
func (self *testGitHostCloudWorld) ask(ctx context.Context, deviceId Id, body []byte) ([]byte, error) {
	self.clock.stateLock.Lock()
	asleep := self.asleep[deviceId]
	if !asleep {
		request := &protocol.GitHostRequest{}
		if err := proto.Unmarshal(body, request); err != nil {
			self.t.Error(err)
		}
		self.asked, self.askedOf = append(self.asked, request), append(self.askedOf, deviceId)
	}
	self.clock.stateLock.Unlock()
	if asleep {
		return nil, context.DeadlineExceeded
	}
	answer, err := self.servers[deviceId].handle(ctx, &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: self.enclaveId}, Body: body})
	self.clock.stateLock.Lock()
	defer self.clock.stateLock.Unlock()
	self.received = append(self.received, answer...)
	return answer, err
}

// The asks so far that sign.
func (self *testGitHostCloudWorld) signs() []*protocol.GitHostRequest {
	self.clock.stateLock.Lock()
	defer self.clock.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.asked), func(request *protocol.GitHostRequest) bool { return request.GetSign() == nil })
}

// Puts a repository on the person's list, and opens it to their cloud computers.
func (self *testGitHostCloudWorld) allow(address *GitHostAddress) {
	self.t.Helper()
	for _, reason := range []GitHostAskReason{GitHostAskFirst, GitHostAskCloud} {
		if err := self.phone.setup.Allow(self.t.Context(), address, reason); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The person's yes to an action the enclave asked for, signed by their phone, changed by edit before it is signed.
func (self *testGitHostCloudWorld) approve(stored *StoredCanonicalAction, edit func(request *protocol.ApprovalRequest, body *protocol.ApprovalDecision)) *ApprovalSpend {
	self.t.Helper()
	approvalId := NewId()
	request := testRecordRequest(self.t, stored.Bytes)
	actionId := stored.ActionId(approvalId)
	request.ApprovalId, request.ActionId, request.RequesterSidecarId = approvalId.Bytes(), actionId[:], self.enclaveId.Bytes()
	request.Approvers, request.Risk = [][]byte{self.net.member.Bytes()}, uint32(protocol.SidecarRisk_SIDECAR_RISK_HIGH)
	request.NotAfterMillis = self.net.timeMs + testConfigHourMs
	body := testSpendDecisionBody(stored, approvalId, self.net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, self.enclaveId,
		self.net.log.State().Pin(), self.net.timeMs+testConfigHourMs)
	if edit != nil {
		edit(request, body)
	}
	requestBytes := testRecordStored(self.t, request)
	parsed, err := ParseStoredApprovalRequest(requestBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	requestSha256 := parsed.Sha256()
	body.RequestSha256 = requestSha256[:]
	signed := testSpendSignedBy(self.t, self.net.phone.sidecarId, self.net.phone.key, body)
	return &ApprovalSpend{ApprovalId: approvalId, Action: stored.Bytes, Request: requestBytes, Decisions: [][]byte{testConfigMarshal(self.t, signed)}}
}

// The enclave's gate: the person's answer, then the effect with it.
func (self *testGitHostCloudWorld) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	self.cards = append(self.cards, stored.Action.GetDeviceAction().GetTitle())
	if !self.says(action.Kind) {
		return ErrApprovalDenied
	}
	if self.onCard != nil {
		self.onCard()
	}
	spend := self.approve(stored, nil)
	if self.onSpend != nil {
		self.onSpend(spend)
	}
	ref, err := action.Effect.Run(withApprovalSpend(ctx, spend), []byte("key"))
	action.Outcome = approvalOutcomeOfRun(ref, err, false)
	return nil
}

// The cloud computer's source with stores on this machine, where a container keeps its own.
type testGitHostCloudSource struct {
	*gitHostCloud
	root string
}

func (self *testGitHostCloudSource) Place(address *GitHostAddress) gitStorePlace {
	return &gitStoreOsPlace{directory: filepath.Join(self.root, gitHostStoreName(address.Name())+".git")}
}

// An agent there with the git tool, over a repository with one commit.
func (self *testGitHostCloudWorld) tool() *gitTestToolWorld {
	self.t.Helper()
	source := newTestGitHostSource(self.t)
	source.write("README.md", "one\n")
	source.commit("First")
	gitStock(self.t, filepath.Join(self.host.server.root, "acme/app.git"), "fetch", "-q", source.dir, "main:main")
	world := newGitTestToolWorld(self.t, nil)
	_, runs, _ := newTestRunStoreOn(self.t, NewSidecarMemoryBackend())
	world.run = newHarnessTestRun(self.t, runs, &HarnessRunArgs{Gate: self})
	world.tool.hosts, world.tool.personOf = &testGitHostCloudSource{gitHostCloud: self.cloud, root: self.t.TempDir()}, self.cloud.Person
	return world
}

// An agent on a cloud computer clones a repository of the person's, commits as them and pushes: the person says yes to the
// repository, to a cloud computer's use of it and to the push, their phone signs each connection, and the key never goes
// to the cloud computer.
func TestGitHostCloudComputer(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	if err := world.phone.setup.SetPerson(t.Context(), true, &GitPerson{Name: "Ada", Email: "ada@people.example"}); err != nil {
		t.Fatal(err)
	}
	tool := world.tool()
	if text, details := tool.git("clone", "git@code.example:acme/app.git"); details.ExitCode != 0 || len(world.cards) != 2 {
		t.Fatalf("%s\n%q", text, world.cards)
	}
	if held := world.phone.allows(t, testGitHostAppAddress()); held == nil || !held.CloudComputers {
		t.Errorf("the person's list has %+v", held)
	}
	if !tool.run.Tainted() {
		t.Error("the run isn't tainted by what the host sent")
	}
	tool.write("app/README.md", "two\n")
	if text, details := tool.git("-C", "app", "commit", "-am", "Second"); details.ExitCode != 0 {
		t.Fatal(text)
	}
	if text, details := tool.git("-C", "app", "push"); details.ExitCode != 0 || !strings.Contains(text, "main -> main") || len(world.cards) != 3 {
		t.Fatalf("%s\n%q", text, world.cards)
	}
	if log := gitStock(t, filepath.Join(world.host.server.root, "acme/app.git"), "log", "-1", "--format=%an <%ae> %cn <%ce> %s", "main"); log != "Ada <ada@people.example> Ada <ada@people.example> Second\n" {
		t.Errorf("%q", log)
	}
	signs := world.signs()
	pushes := 0
	for _, request := range signs {
		if approved := request.GetSign().GetApproval() != nil; approved != (request.GetSign().GetProgram() == string(gitHostReceivePack)) {
			t.Errorf("%s with an approval: %v", request.GetSign().GetProgram(), approved)
		} else if approved {
			pushes += 1
		}
	}
	if pushes != 1 || len(signs) < 2 {
		t.Errorf("%d signatures, %d of them for a push", len(signs), pushes)
	}
	signer, release, err := world.phone.setup.Signer(t.Context(), world.key.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if len(world.received) == 0 || bytes.Contains(world.received, []byte("PRIVATE KEY")) || !bytes.Contains(world.received, signer.PublicKey().Marshal()) {
		t.Error("the cloud computer got something else than the key's public half")
	}
}

// Taking the repository off the list, or closing it to cloud computers, ends their use of it at the next connection.
func TestGitHostCloudComputerClosed(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	world.allow(testGitHostAppAddress())
	tool := world.tool()
	if text, details := tool.git("clone", "git@code.example:acme/app.git"); details.ExitCode != 0 || len(world.cards) != 0 {
		t.Fatalf("%s\n%q", text, world.cards)
	}
	world.says = func(SidecarActionKind) bool { return false }
	if err := world.phone.setup.RemoveRepository(t.Context(), true, testGitHostAppAddress().Name()); err != nil {
		t.Fatal(err)
	}
	signed := len(world.signs())
	if _, details := tool.git("-C", "app", "fetch"); details.ExitCode == 0 || len(world.cards) != 1 || len(world.signs()) != signed {
		t.Errorf("a repository taken off the list: %+v, %q", details, world.cards)
	}
}

// Where no device answers, the person is asked, and one they have at hand then answers. A no ends the command. The yes
// alone puts nothing on the list.
func TestGitHostCloudComputerAway(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	world.allow(testGitHostAppAddress())
	tool := world.tool()
	for _, device := range []Id{world.phone.id, world.laptop.id} {
		world.asleep[device] = true
	}
	world.says = func(SidecarActionKind) bool { return false }
	if _, details := tool.git("clone", "git@code.example:acme/app.git"); details.ExitCode == 0 || len(world.cards) != 1 {
		t.Fatalf("with no device and a no: %+v, %q", details, world.cards)
	}
	world.says = func(SidecarActionKind) bool { return true }
	world.onCard = func() {
		world.clock.stateLock.Lock()
		defer world.clock.stateLock.Unlock()
		world.asleep = map[Id]bool{}
	}
	if text, details := tool.git("clone", "git@code.example:acme/app.git"); details.ExitCode != 0 || len(world.cards) != 2 {
		t.Fatalf("%s\n%q", text, world.cards)
	}
	if other := world.phone.allows(t, &GitHostAddress{User: "git", Host: "code.example", Path: "acme/private.git"}); other != nil {
		t.Errorf("the yes opened %+v", other)
	}
}

// A push that reaches a device without the person's yes to exactly it isn't signed, and the host hears of none.
func TestGitHostCloudComputerPushUnapproved(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	if err := world.phone.setup.SetPerson(t.Context(), true, &GitPerson{Name: "Ada", Email: "ada@people.example"}); err != nil {
		t.Fatal(err)
	}
	world.allow(testGitHostAppAddress())
	tool := world.tool()
	tool.git("clone", "git@code.example:acme/app.git")
	tool.write("app/README.md", "two\n")
	if text, details := tool.git("-C", "app", "commit", "-am", "Second"); details.ExitCode != 0 {
		t.Fatal(text)
	}
	world.onSpend = func(spend *ApprovalSpend) { spend.Decisions = nil }
	if text, details := tool.git("-C", "app", "push"); details.ExitCode == 0 {
		t.Fatal(text)
	}
	if slices.ContainsFunc(world.host.server.noted(), func(event string) bool { return strings.HasPrefix(event, "exec git-receive-pack") }) {
		t.Error("the host was sent a push")
	}
}

// What a device signs is one login to the repository's own host, and for a push the person's own yes to it. Everything
// else that an enclave could send is refused.
func TestGitHostDeviceSigns(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	world.allow(testGitHostAppAddress())
	args := *world.host.args
	args.Authority, args.CloudComputer, args.Address = &gitHostCloudAuthority{cloud: world.cloud}, true, "git@code.example:acme/app.git"
	session, err := gitHostOpen(t.Context(), &args)
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	signs := world.signs()
	if len(signs) != 1 {
		t.Fatalf("%d signatures for one connection", len(signs))
	}
	ask := func(edit func(request *protocol.GitHostRequest, sign *protocol.GitHostSign)) (string, []byte) {
		t.Helper()
		request := proto.Clone(signs[0]).(*protocol.GitHostRequest)
		if edit != nil {
			edit(request, request.GetSign())
		}
		body, err := proto.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := world.servers[world.phone.id].handle(t.Context(), &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: world.enclaveId}, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		result := &protocol.GitHostResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		return result.GetRefusal(), result.GetSignature()
	}
	if refusal, signature := ask(nil); refusal != "" || len(signature) == 0 {
		t.Fatalf("the login itself: %q", refusal)
	}
	for name, edit := range map[string]func(request *protocol.GitHostRequest){
		"nothing asked":              func(request *protocol.GitHostRequest) { request.Sign = nil },
		"what is set up beside sign": func(request *protocol.GitHostRequest) { request.Read = &protocol.GitHostRead{} },
		"a change of the list beside sign": func(request *protocol.GitHostRequest) {
			request.Allow = &protocol.GitHostAllow{}
		},
	} {
		request := proto.Clone(signs[0]).(*protocol.GitHostRequest)
		edit(request)
		body, err := proto.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		_, err = world.servers[world.phone.id].handle(t.Context(), &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: world.enclaveId}, Body: body})
		var refused *SubprotocolError
		if !errors.As(err, &refused) || refused.Code != protocol.ErrorCode_ERR_INVALID_ARGUMENT {
			t.Errorf("%s: %v", name, err)
		}
	}
	login := func(sign *protocol.GitHostSign, edit func(login *gitHostLogin)) {
		read, err := parseGitHostLogin(sign.Data)
		if err != nil {
			t.Fatal(err)
		}
		edit(read)
		sign.Data = ssh.Marshal(read)
	}
	push := testGitPushFull()
	push.Repository = testGitHostAppAddress().Name()
	pushed := func(repository string, edit func(request *protocol.ApprovalRequest, body *protocol.ApprovalDecision)) *protocol.GitHostApproval {
		t.Helper()
		made := *push
		made.Repository = repository
		// a push names no repository beside its own twice
		made.AlsoRead = slices.DeleteFunc(slices.Clone(push.AlsoRead), func(name string) bool { return name == repository })
		action, err := NewGitPushAction(&made)
		if err != nil {
			t.Fatal(err)
		}
		spend := world.approve(action, edit)
		return &protocol.GitHostApproval{Request: spend.Request, Decisions: spend.Decisions}
	}
	receive := func(sign *protocol.GitHostSign, approval *protocol.GitHostApproval) {
		sign.Program, sign.Approval = string(gitHostReceivePack), approval
	}
	otherHost := newTestGitHostKey(t)
	for _, test := range []struct {
		name string
		edit func(request *protocol.GitHostRequest, sign *protocol.GitHostSign)
		want string
	}{
		{name: "a repository not on the list", want: "ask", edit: func(request *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			request.Address = "ssh://git@code.example/acme/private.git"
		}},
		{name: "another key", want: "ask", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { sign.KeyId = NewId().Bytes() }},
		{name: "another connection", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			login(sign, func(login *gitHostLogin) { login.Session[0] ^= 1 })
		}},
		{name: "another user", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			login(sign, func(login *gitHostLogin) { login.User = "root" })
		}},
		{name: "another service", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			login(sign, func(login *gitHostLogin) { login.Service = "ssh-userauth" })
		}},
		{name: "another public key", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			login(sign, func(login *gitHostLogin) { login.PublicKey = otherHost.PublicKey().Marshal() })
		}},
		{name: "bytes after the login", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { sign.Data = append(sign.Data, 0) }},
		{name: "bytes that are no login", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { sign.Data = []byte("SSHSIG a file") }},
		{name: "a host that isn't the repository's", want: gitHostWireCode(ErrGitHostKeyChanged), edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			read, _ := parseGitHostLogin(sign.Data)
			signature, err := otherHost.Sign(nil, read.Session)
			if err != nil {
				t.Fatal(err)
			}
			sign.HostKey, sign.HostSignature = otherHost.PublicKey().Marshal(), ssh.Marshal(signature)
		}},
		{name: "no word of the host's", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { sign.HostSignature = nil }},
		{name: "another program", want: "login", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { sign.Program = "sh" }},
		{name: "a push with no yes", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { receive(sign, nil) }},
		{name: "a push with a yes to another repository", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			receive(sign, pushed("code.example/acme/private", nil))
		}},
		{name: "a yes another device asked for", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			receive(sign, pushed(push.Repository, func(request *protocol.ApprovalRequest, body *protocol.ApprovalDecision) {
				request.RequesterSidecarId, body.RequesterSidecarId = world.net.otherDevice.sidecarId.Bytes(), world.net.otherDevice.sidecarId.Bytes()
			}))
		}},
		{name: "a no", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			receive(sign, pushed(push.Repository, func(_ *protocol.ApprovalRequest, body *protocol.ApprovalDecision) {
				body.Decision = uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
			}))
		}},
		{name: "a yes that is over", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			receive(sign, pushed(push.Repository, func(_ *protocol.ApprovalRequest, body *protocol.ApprovalDecision) {
				body.NotAfterMillis = world.net.timeMs - testConfigHourMs
			}))
		}},
		{name: "a yes to one request under another", want: "push_not_approved", edit: func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) {
			approval := pushed(push.Repository, nil)
			approval.Decisions = pushed(push.Repository, nil).Decisions
			receive(sign, approval)
		}},
	} {
		if refusal, signature := ask(test.edit); refusal != test.want || len(signature) != 0 {
			t.Errorf("%s: %q, want %q", test.name, refusal, test.want)
		}
	}

	// the yes to a push signs so many connections and no more
	approval := pushed(push.Repository, nil)
	for at := range DefaultGitHostSettings().CloudPushSignCount + 1 {
		refusal, _ := ask(func(_ *protocol.GitHostRequest, sign *protocol.GitHostSign) { receive(sign, approval) })
		if last := at == DefaultGitHostSettings().CloudPushSignCount; last != (refusal == "push_not_approved") {
			t.Errorf("signature %d of an approved push: %q", at+1, refusal)
		}
	}
	// and one cloud computer is signed for so often in a while
	refusal := ""
	for range DefaultGitHostSettings().CloudSignCount {
		refusal, _ = ask(nil)
	}
	if refusal != "too_many" {
		t.Errorf("after too many signatures: %q", refusal)
	}
	world.clock.Advance(DefaultGitHostSettings().CloudWindow)
	if refusal, _ := ask(nil); refusal != "" {
		t.Errorf("in the next while: %q", refusal)
	}

	// nobody but the person's own enclave gets an answer
	body, _ := proto.Marshal(signs[0])
	for _, peer := range []*SubprotocolPeerIdentity{nil, {SidecarId: NewId()}, {SidecarId: world.enclaveId, Restricted: true}} {
		var refused *SubprotocolError
		if _, err := world.servers[world.phone.id].handle(t.Context(), &SubprotocolRequest{Peer: peer, Body: body}); !errors.As(err, &refused) || refused.Code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
			t.Errorf("a peer %+v: %v", peer, err)
		}
	}
}

// A device changes the list by the person's yes to exactly that change.
func TestGitHostDeviceAllows(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	address := testGitHostAppAddress()
	allow := func(use *GitRepositoryUse) error {
		t.Helper()
		action, err := NewGitRepositoryUseAction(use)
		if err != nil {
			t.Fatal(err)
		}
		return world.cloud.Allow(withApprovalSpend(t.Context(), world.approve(action, nil)), address, use.Reason)
	}
	if err := world.cloud.Allow(t.Context(), address, GitHostAskFirst); !errors.Is(err, ErrGitHostAsk) {
		t.Errorf("with no yes: %v", err)
	}
	for name, use := range map[string]*GitRepositoryUse{
		"a yes to another repository":     {Repository: "code.example/acme/private", Reason: GitHostAskFirst},
		"cloud computers before the list": {Repository: address.Name(), Reason: GitHostAskCloud},
		"a yes to a device that answers":  {Repository: address.Name(), Reason: GitHostAskAway},
	} {
		if err := allow(use); !errors.Is(err, ErrGitHostAsk) || world.phone.allows(t, address) != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := allow(&GitRepositoryUse{Repository: address.Name(), Reason: GitHostAskFirst}); err != nil {
		t.Fatal(err)
	}
	if held := world.phone.allows(t, address); held == nil || held.CloudComputers {
		t.Errorf("after the first yes: %+v", held)
	}
	if err := allow(&GitRepositoryUse{Repository: address.Name(), Reason: GitHostAskCloud}); err != nil {
		t.Fatal(err)
	}
	if held := world.phone.allows(t, address); held == nil || !held.CloudComputers {
		t.Errorf("after the second yes: %+v", held)
	}
}

// One yes changes the list once: what the person takes back afterwards stays taken back, until they say yes again.
func TestGitHostDeviceAllowsOnce(t *testing.T) {
	world := newTestGitHostCloudWorld(t)
	address := testGitHostAppAddress()
	said := func(reason GitHostAskReason) *ApprovalSpend {
		t.Helper()
		action, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: address.Name(), Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		return world.approve(action, nil)
	}
	allow := func(yes *ApprovalSpend, reason GitHostAskReason) error {
		return world.cloud.Allow(withApprovalSpend(t.Context(), yes), address, reason)
	}
	remove := func() {
		t.Helper()
		if err := world.phone.setup.RemoveRepository(t.Context(), true, address.Name()); err != nil {
			t.Fatal(err)
		}
	}
	first, cloud := said(GitHostAskFirst), said(GitHostAskCloud)
	if err := allow(first, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if err := allow(cloud, GitHostAskCloud); err != nil {
		t.Fatal(err)
	}
	remove()
	if err := allow(first, GitHostAskFirst); !errors.Is(err, ErrGitHostAsk) || world.phone.allows(t, address) != nil {
		t.Errorf("a used yes put the repository on the list again: %v", err)
	}
	if err := allow(said(GitHostAskFirst), GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if err := allow(cloud, GitHostAskCloud); !errors.Is(err, ErrGitHostAsk) {
		t.Errorf("a used yes opened the repository to cloud computers again: %v", err)
	}
	if held := world.phone.allows(t, address); held == nil || held.CloudComputers {
		t.Errorf("after a new yes to the list alone: %+v", held)
	}
}

// The host's word is read from what it sends, however it is cut up; anything else ends the reading with nothing.
func TestGitHostProof(t *testing.T) {
	packet := func(message []byte) []byte {
		padding := 8 - (5+len(message))%8 + 4
		sent := ssh.Marshal(&struct{ Length uint32 }{Length: uint32(1 + len(message) + padding)})
		return append(append(append(sent, byte(padding)), message...), make([]byte, padding)...)
	}
	sent := slices.Concat([]byte("hello\r\nSSH-2.0-host\r\n"), packet([]byte{20, 1, 2, 3}),
		packet(ssh.Marshal(&gitHostProofMessage{HostKey: []byte("key"), Share: []byte("share"), Signature: []byte("signature")})), packet([]byte{gitHostProofNewKeys}), []byte("encrypted"))
	for _, size := range []int{1, 7, len(sent)} {
		proof := &gitHostProof{}
		for part := range slices.Chunk(sent, size) {
			proof.take(part)
		}
		if key, signature := proof.read(); string(key) != "key" || string(signature) != "signature" || !proof.done || proof.waiting != nil {
			t.Errorf("in parts of %d: %q, %q", size, key, signature)
		}
	}
	for name, sent := range map[string][]byte{
		"no SSH":             bytes.Repeat([]byte("a line\n"), gitHostProofByteCount/4),
		"a packet too large": []byte("SSH-2.0-host\r\n\xff\xff\xff\xff\x04"),
		"an empty packet":    []byte("SSH-2.0-host\r\n\x00\x00\x00\x05\x04\x00\x00\x00\x00"),
	} {
		proof := &gitHostProof{}
		for part := range slices.Chunk(sent, 4096) {
			proof.take(part)
		}
		if key, signature := proof.read(); key != nil || signature != nil || gitHostProofByteCount < len(proof.waiting) {
			t.Errorf("%s: %q, %q, %d bytes kept", name, key, signature, len(proof.waiting))
		}
	}
}

// Every refusal has its own code on the wire, and a code comes back as its error.
func TestGitHostWireRefusals(t *testing.T) {
	codes := map[string]bool{}
	for _, refusal := range gitHostWireRefusals {
		if refusal.code == "" || !errors.Is(gitHostWireError(refusal.code), refusal.err) && !codes[refusal.code] {
			t.Errorf("%q stands for %v, not %v", refusal.code, gitHostWireError(refusal.code), refusal.err)
		}
		codes[refusal.code] = true
	}
	if err := gitHostWireError("something newer"); !errors.Is(err, errGitHostAnswer) {
		t.Errorf("a code of a newer device: %v", err)
	}
	if code := gitHostWireCode(errors.New("another")); code != "" {
		t.Errorf("an error with no code: %q", code)
	}
}

// Only a standing agents' enclave of the device's own person is answered, and an enclave asks only that person's own
// standing devices.
func TestGitHostSponsored(t *testing.T) {
	net := newTestEnclaveNet(t)
	sidecarOf := func(label string, admit func(device testConfigDevice) *protocol.SidecarAdmit) *Sidecar {
		t.Helper()
		device := testConfigDevice{sidecarId: testConfigId(label), memberId: net.member, key: testConfigDeviceKey(label)}
		sidecar := newTestBridgeFileSidecar(t, net.networkId, device.sidecarId)
		admission := admit(device)
		admission.IdentityPublicKey = bytes.Clone(sidecar.currentIdentity().IdentityPublicKey)
		net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission)
		client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
		client.configLog.Store(net.log)
		sidecar.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
		clock := newIdentityTestClock()
		clock.current = time.UnixMilli(net.timeMs)
		sidecar.clock = clock
		return sidecar
	}
	phone := sidecarOf("git phone", func(device testConfigDevice) *protocol.SidecarAdmit {
		return net.admission(device, nil, false, 0, 0)
	})
	enclave := sidecarOf("git enclave", func(device testConfigDevice) *protocol.SidecarAdmit {
		return net.enclaveAdmission(device, net.member, testConfigId("git enclave tag"))
	})
	phoneId, enclaveId := phone.Identity().SidecarId, enclave.Identity().SidecarId
	other, otherDevice := net.consentedMember("git other")
	otherEnclave := net.incarnation("git other enclave")
	net.mustPost(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(otherEnclave, other, testConfigId("git other enclave tag")))

	if memberId, states, err := phone.gitHostSponsored(enclaveId); err != nil || memberId != net.member || states == nil {
		t.Fatalf("the person's own enclave: %v, %v", memberId, err)
	}
	for name, peerId := range map[string]Id{
		"another person's enclave": otherEnclave.sidecarId, "another person's device": otherDevice.sidecarId,
		"the person's own device": net.sponsorDevice.sidecarId, "nobody": NewId(),
	} {
		if _, _, err := phone.gitHostSponsored(peerId); err == nil {
			t.Errorf("%s is answered", name)
		}
	}
	if _, _, err := enclave.gitHostSponsored(enclaveId); err == nil {
		t.Error("an enclave answers")
	}
	if memberId, _, err := enclave.gitHostSponsor(); err != nil || memberId != net.member {
		t.Errorf("whom the enclave works for: %v, %v", memberId, err)
	}
	if _, _, err := phone.gitHostSponsor(); err == nil {
		t.Error("a device works for somebody")
	}
	devices, err := enclave.gitHostDevices(16)
	if err != nil || len(devices) != 2 || !slices.Contains(devices, phoneId) || !slices.Contains(devices, net.sponsorDevice.sidecarId) {
		t.Errorf("the enclave asks %v, %v", devices, err)
	}
	if devices, err := enclave.gitHostDevices(1); err != nil || len(devices) != 1 {
		t.Errorf("one at most: %v, %v", devices, err)
	}
	net.clockPast(enclaveId, phone)
	if _, _, err := phone.gitHostSponsored(enclaveId); err == nil {
		t.Error("an enclave whose time is over is answered")
	}
}

// Moves the sidecar's clock past the end of an enclave's admission.
func (self *testEnclaveNet) clockPast(enclaveId Id, sidecar *Sidecar) {
	self.t.Helper()
	sidecar.clock.(*identityTestClock).current = time.UnixMilli(self.log.State().SidecarRow(enclaveId).GetNotAfter() + 1)
}
