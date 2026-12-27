//go:build !ios_extension && !sidecar_http

// Outside git hosts on a person's cloud computer (DESIGN-THIRD-PASS.md entry 6, §57; owner decisions 1146, 1147, 1593):
// the enclave's daemon reaches a repository as a device does, by gitHostOpen and all it holds an agent to, but the
// person's list and their SSH key stay on their own devices, which it asks (GIT_HOST; git_host_device.go answers).
//
//	list       what a device says of a repository as it is asked, each time anew: nothing of it is kept, so a repository
//	           that the person takes off the list, or closes to cloud computers, is closed at the next connection
//	asked      every device of the person that stands, all at once, the one that answered last a moment earlier. The
//	           first that can answer does, and the same one signs
//	signature  for the one connection that stands: the device is sent what an SSH client signs, with the host's own
//	           signature over that connection (git_host_proof.go), and for a push the person's yes as the gate has it
//	           (ApprovalSpend). It answers a signature and never the key
//	nobody     where no device answers, the person is asked (GitHostAskAway): their yes comes from a device that is
//	           awake, which then has CloudWakeTimeout to answer. It allows nothing by itself
//	way out    the enclave's own mode, whatever it is: one without internet reaches no host
//
// All of it runs in the daemon, outside the agents' container. An agent there sees a git transfer's result, as on a
// device.
//
// Safe for concurrent use; an authority is one command's.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const gitHostCloudComponentName = "git-host-cloud"

// None of the person's devices answered a cloud computer.
var ErrGitHostAway = errors.New("git: none of the person's devices answered, and only they have the SSH key")

// An answer that isn't one to what was asked.
var errGitHostAnswer = errors.New("git: a device's answer does not read")

const (
	// How much earlier the device that answered last is asked than the others.
	gitHostCloudHeadStart = time.Second
	// How often a device is looked for while the person's yes waits for one.
	gitHostCloudWakeInterval = 2 * time.Second
)

// The refusals that go between a device and an enclave: the ones only a transfer meets, then the ones a page shows.
// Their codes are the wire's, so none is ever given another meaning.
var gitHostWireRefusals = append([]gitRefusal{
	{err: ErrGitHostAsk, code: "ask"},
	{err: ErrGitHostPushNotApproved, code: "push_not_approved"},
	{err: ErrGitHostKeyWaiting, code: "key_waiting"},
	{err: ErrGitHostKeyUnusable, code: "key_unusable"},
	{err: ErrGitHostTooMany, code: "too_many"},
	{err: errGitHostLogin, code: "login"},
}, gitHostRefusals...)

// Refusals of a device that say nothing of another one, which may have the key, the rows or a newer version.
var gitHostOtherDevice = []error{
	ErrGitHostDevice, ErrGitHostKeyWaiting, ErrSidecarNoIdentity, ErrComputePolicyUnread, ErrComputeComponentUnavailable, ErrGitHostAccessInvalid,
	ErrGitHostKeyRecordInvalid, ErrGitHostTooMany,
}

// An error's code on the wire, "" for one that has none.
func gitHostWireCode(err error) string {
	if refusal := gitRefusalOf(gitHostWireRefusals, err); refusal != nil {
		return refusal.Code
	}
	return ""
}

// The error a device's code stands for. One this build doesn't know is no answer.
func gitHostWireError(code string) error {
	at := slices.IndexFunc(gitHostWireRefusals, func(refusal gitRefusal) bool { return refusal.code == code })
	if at < 0 {
		return errGitHostAnswer
	}
	return gitHostWireRefusals[at].err
}

// Serves every Sidecar; only an agents' enclave's is ever used.
func init() {
	registerComputeComponent(gitHostCloudComponentName, newSidecarGitHostCloud, nil)
}

// What the enclave's side works with.
type gitHostCloudArgs struct {
	// Ends what runs with no call's context.
	Ctx      context.Context
	Hosts    []*GitHost
	Settings *GitHostSettings
	// The person's devices that an ask may go to, the likeliest to answer first.
	Devices func() ([]Id, error)
	// Sends one ask to a device, and answers what it said.
	Ask func(ctx context.Context, deviceId Id, body []byte) ([]byte, error)
	// ErrGitHostOff where the team turned outside hosts off, as far as this enclave knows: a device checks it too.
	Allowed func(ctx context.Context) error
	// Dials by the enclave's own mode.
	Dial  func(ctx context.Context, host string, port int) (net.Conn, error)
	Clock Clock
}

// A cloud computer's outside git hosts. See gitHostSource and the file header.
type gitHostCloud struct {
	args *gitHostCloudArgs

	stateLock sync.Mutex
	// the device that answered last
	answeredId Id
	// the person's name and email as a device said them last
	person *GitPerson
}

var (
	_ gitHostSource          = (*gitHostCloud)(nil)
	_ gitHostWaker           = (*gitHostCloud)(nil)
	_ gitHostRemoteAuthority = (*gitHostCloudAuthority)(nil)
)

// Over a Sidecar's session, state and egress.
func newSidecarGitHostCloud(sidecar *Sidecar) (*gitHostCloud, error) {
	settings := DefaultGitHostSettings()
	dialer := &modelEnclaveLocalDialer{open: sidecar.fetchSessionOpener(nil)}
	return &gitHostCloud{args: &gitHostCloudArgs{
		Ctx: sidecar.ctx, Hosts: DefaultGitHosts(), Settings: settings, Clock: sidecar.clock,
		Devices: func() ([]Id, error) { return sidecar.gitHostDevices(settings.CloudDeviceCount) },
		Ask:     sidecar.askGitHostDevice,
		Allowed: func(ctx context.Context) error {
			if _, err := sidecar.gitHostRoute(); errors.Is(err, ErrGitHostOff) {
				return err
			}
			return nil
		},
		Dial: func(ctx context.Context, host string, port int) (net.Conn, error) {
			if !sidecar.webFetchEnclave() {
				return nil, ErrGitHostDevice
			}
			return gitHostDialBy(ctx, dialer, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}, host, func(session ServiceEgressDialSession, addrs []netip.Addr) (net.Conn, error) {
				return session.DialPinned(ctx, host, uint16(port), addrs)
			})
		},
	}}, nil
}

// The outside hosts of an agents' enclave, nil where this is none.
func (self *Sidecar) gitHostCloud() *gitHostCloud {
	if !self.webFetchEnclave() {
		return nil
	}
	if _, _, err := self.gitHostSponsor(); err != nil {
		return nil
	}
	cloud, err := sidecarComputeComponent[gitHostCloud](self, gitHostCloudComponentName)
	if err != nil {
		return nil
	}
	return cloud
}

// This agents' enclave's person, with the state that says so.
func (self *Sidecar) gitHostSponsor() (Id, *ConfigState, error) {
	state, err := self.enclaveDaemonState()
	if err != nil {
		return Id{}, nil, err
	}
	identity := self.Identity()
	if identity == nil {
		return Id{}, nil, ErrSidecarNoIdentity
	}
	row, standing := state.standingSidecar(identity.SidecarId, self.clock.Now().UnixMilli())
	enclave, isEnclave := ConfigRowEnclaveAdmission(row)
	if !standing || !isEnclave || !enclave.Agents {
		return Id{}, nil, ErrGitHostDevice
	}
	return enclave.MemberId, state, nil
}

// The standing devices of this enclave's person that they consented to, at most so many: the ones a session stands with
// first, then the newest.
func (self *Sidecar) gitHostDevices(most int) ([]Id, error) {
	memberId, state, err := self.gitHostSponsor()
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	subprotocol := self.runningSubprotocol()
	now := self.clock.Now().UnixMilli()
	type device struct {
		id   Id
		near bool
		row  *bridge.SidecarRow
	}
	devices := []device{}
	for id := range state.sidecars {
		row, standing := state.standingSidecar(id, now)
		member, isMember := configRowMember(row)
		if !standing || !isMember || member != memberId || row.GetEphemeral() || configRowEnclave(row) || state.Suspended(id) || !acl.ConsentedFor(id, memberId) {
			continue
		}
		near := false
		if subprotocol != nil {
			_, near = listenersAdmittedClientOf(subprotocol, id, state.Sidecar(id))
		}
		devices = append(devices, device{id: id, near: near, row: row})
	}
	slices.SortFunc(devices, func(a device, b device) int {
		if a.near != b.near {
			if a.near {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.row.GetAdmittedAt(), a.row.GetAdmittedAt()), a.id.Cmp(b.id))
	})
	ids := []Id{}
	for _, device := range devices[:min(len(devices), most)] {
		ids = append(ids, device.id)
	}
	return ids, nil
}

// Sends one ask to one of the person's devices over the running client, to the device that its admission names alone.
func (self *Sidecar) askGitHostDevice(ctx context.Context, deviceId Id, body []byte) ([]byte, error) {
	subprotocol := self.runningSubprotocol()
	if subprotocol == nil {
		return nil, ErrGitHostAway
	}
	clientId, err := self.listenersHostClient(ctx, subprotocol, deviceId)
	if err != nil {
		return nil, err
	}
	if err := subprotocol.EnsureHello(ctx, clientId); err != nil {
		return nil, err
	}
	peer, ok := subprotocol.PeerIdentity(clientId)
	if !ok || peer.SidecarId != deviceId || peer.Restricted {
		return nil, errGitHostAnswer
	}
	return subprotocol.Call(ctx, clientId, protocol.MessageType_GIT_HOST, body, &CallOptions{checkPeer: func(current *SubprotocolPeerIdentity) bool {
		return listenersSamePeer(peer, current)
	}})
}

// One ask of one device: its answer, the error its refusal stands for, or why there is none.
func (self *gitHostCloud) ask(ctx context.Context, deviceId Id, request *protocol.GitHostRequest) (*protocol.GitHostResult, error) {
	body, err := proto.Marshal(request)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, self.args.Settings.CloudAnswerTimeout)
	defer cancel()
	answer, err := self.args.Ask(ctx, deviceId, body)
	if err != nil {
		return nil, errors.Join(ErrGitHostAway, err)
	}
	result := &protocol.GitHostResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		return nil, errors.Join(ErrGitHostAway, errGitHostAnswer)
	}
	if code := result.GetRefusal(); code != "" {
		err := gitHostWireError(code)
		if errors.Is(err, errGitHostAnswer) {
			return nil, errors.Join(ErrGitHostAway, err)
		}
		return nil, err
	}
	return result, nil
}

// The person's devices, the one that answered last first, and whether it is among them.
func (self *gitHostCloud) devices() ([]Id, bool, error) {
	devices, err := self.args.Devices()
	if err != nil {
		return nil, false, err
	}
	self.stateLock.Lock()
	answeredId := self.answeredId
	self.stateLock.Unlock()
	at := slices.Index(devices, answeredId)
	if at < 0 {
		return devices, false, nil
	}
	return append([]Id{answeredId}, slices.Delete(slices.Clone(devices), at, at+1)...), true, nil
}

// Notes the device that answered.
func (self *gitHostCloud) answered(deviceId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answeredId = deviceId
}

// Whether an error of one device leaves the question to another.
func gitHostAsksOthers(err error) bool {
	return errors.Is(err, ErrGitHostAway) || slices.ContainsFunc(gitHostOtherDevice, func(other error) bool { return errors.Is(err, other) })
}

// What a device said of a repository, with the device.
type gitHostCloudRead struct {
	deviceId Id
	setUp    *protocol.GitHostSetUp
}

// Asks the person's devices what they set up: see the file header's asked row. Where each device answered and none can
// say, the refusal is theirs; ErrGitHostAway where one or more didn't answer.
func (self *gitHostCloud) read(ctx context.Context, address *GitHostAddress) (*gitHostCloudRead, error) {
	devices, known, err := self.devices()
	if err != nil {
		return nil, err
	}
	if len(devices) == 0 {
		return nil, ErrGitHostAway
	}
	request := &protocol.GitHostRequest{Ask: &protocol.GitHostRequest_Read{Read: &protocol.GitHostRead{}}}
	if address != nil {
		request.Address = address.Url()
	}
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type said struct {
		read *gitHostCloudRead
		err  error
	}
	answers := make(chan *said, len(devices))
	start := func(ids []Id) {
		for _, id := range ids {
			go func() {
				result, err := self.ask(askCtx, id, request)
				if err == nil && result.GetSetUp() == nil {
					err = errors.Join(ErrGitHostAway, errGitHostAnswer)
				}
				answers <- &said{read: &gitHostCloudRead{deviceId: id, setUp: result.GetSetUp()}, err: err}
			}()
		}
	}
	waiting := devices
	if known {
		start(devices[:1])
		waiting = devices[1:]
	} else {
		start(devices)
		waiting = nil
	}
	headStart := time.NewTimer(gitHostCloudHeadStart)
	defer headStart.Stop()
	others := func() {
		start(waiting)
		waiting = nil
	}
	var refused error
	away := false
	for range devices {
		var answer *said
		for answer == nil {
			select {
			case answer = <-answers:
			case <-headStart.C:
				others()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if answer.err == nil {
			self.answered(answer.read.deviceId)
			self.keepPerson(answer.read.setUp)
			return answer.read, nil
		}
		if !gitHostAsksOthers(answer.err) {
			self.answered(answer.read.deviceId)
			return nil, answer.err
		}
		if errors.Is(answer.err, ErrGitHostAway) {
			away = true
		} else {
			refused = cmp.Or(refused, answer.err)
		}
		others()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if away {
		return nil, ErrGitHostAway
	}
	return nil, refused
}

// Keeps the person's name and email for the commits that follow, until a device says another.
func (self *gitHostCloud) keepPerson(setUp *protocol.GitHostSetUp) {
	person := &GitPerson{Name: setUp.GetPersonName(), Email: setUp.GetPersonEmail()}
	if person.check(self.args.Settings) != nil {
		person = nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.person = person
}

// The name and email on the person's commits, nil where they set none: as a device said them last, else asked for.
func (self *gitHostCloud) Person(ctx context.Context) (*GitPerson, error) {
	kept := func() *GitPerson {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.person
	}
	if person := kept(); person != nil {
		return person, nil
	}
	if _, err := self.read(ctx, nil); err != nil {
		return nil, err
	}
	return kept(), nil
}

// Tells the person's devices that a commit waits for their name and email. See gitHostSource.
func (self *gitHostCloud) WantPerson() {
	devices, _, err := self.devices()
	if err != nil {
		return
	}
	for _, id := range devices {
		go self.ask(self.args.Ctx, id, &protocol.GitHostRequest{Ask: &protocol.GitHostRequest_Read{Read: &protocol.GitHostRead{PersonWanted: true}}})
	}
}

// See gitHostSource.
func (self *gitHostCloud) Open(run gitHostRun) (*gitHostOpenArgs, error) {
	return &gitHostOpenArgs{
		Hosts: self.args.Hosts, Settings: self.args.Settings, Authority: &gitHostCloudAuthority{cloud: self}, Run: run, Dial: self.args.Dial, CloudComputer: true,
	}, nil
}

// None here: a container's store is its own (git_container_store.go). See gitHostSource.
func (self *gitHostCloud) Place(address *GitHostAddress) gitStorePlace {
	return nil
}

// Whether a yes to a repository would open it here, as a device says. See gitHostSource.
func (self *gitHostCloud) Ready(ctx context.Context, address *GitHostAddress) error {
	read, err := self.read(ctx, address)
	if err != nil {
		return err
	}
	if code := read.setUp.GetNotReady(); code != "" {
		return gitHostWireError(code)
	}
	return nil
}

// Has a device of the person's carry out their yes, by which this runs. See gitHostSource.
func (self *gitHostCloud) Allow(ctx context.Context, address *GitHostAddress, reason GitHostAskReason) error {
	approval := gitHostSpendApproval(ctx)
	if approval == nil {
		return ErrGitHostAsk
	}
	devices, _, err := self.devices()
	if err != nil {
		return err
	}
	request := &protocol.GitHostRequest{Address: address.Url(), Ask: &protocol.GitHostRequest_Allow{Allow: &protocol.GitHostAllow{Approval: approval}}}
	err = ErrGitHostAway
	// one after another: the same change made by two at once would be decided twice
	for _, id := range devices {
		if _, err = self.ask(ctx, id, request); err == nil {
			self.answered(id)
			return nil
		}
		if !gitHostAsksOthers(err) || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// Waits until a device answers, as long as the person's yes gives it. See gitHostWaker.
func (self *gitHostCloud) Wake(ctx context.Context, address *GitHostAddress) {
	ctx, cancel := context.WithTimeout(ctx, self.args.Settings.CloudWakeTimeout)
	defer cancel()
	for ctx.Err() == nil {
		if _, err := self.read(ctx, address); !errors.Is(err, ErrGitHostAway) {
			return
		}
		select {
		case <-time.After(gitHostCloudWakeInterval):
		case <-ctx.Done():
		}
	}
}

// The person's yes that the running effect spends, as a device holds it; nil outside one.
func gitHostSpendApproval(ctx context.Context) *protocol.GitHostApproval {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(spend.Request) == 0 || len(spend.Decisions) == 0 {
		return nil
	}
	return &protocol.GitHostApproval{Request: spend.Request, Decisions: spend.Decisions}
}

// The person's list and key for one command, by the device that answers it.
type gitHostCloudAuthority struct {
	cloud *gitHostCloud

	stateLock sync.Mutex
	// what the last answer said, for the connection that follows it
	last *gitHostCloudRead
}

// See gitHostAuthority.
func (self *gitHostCloudAuthority) Allowed(ctx context.Context) error {
	return self.cloud.args.Allowed(ctx)
}

// See gitHostAuthority: a *GitHostAskError where no device answers. The rows are held as this enclave's own would be.
func (self *gitHostCloudAuthority) Access(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error) {
	read, err := self.cloud.read(ctx, address)
	if errors.Is(err, ErrGitHostAway) {
		return nil, &GitHostAskError{Address: address, Reason: GitHostAskAway}
	}
	if err != nil {
		return nil, err
	}
	settings := self.cloud.args.Settings
	access := &GitHostAccess{}
	if row := read.setUp.GetRepository(); len(row) != 0 {
		repository, err := ParseGitHostRepository(row, settings)
		if err != nil {
			return nil, err
		}
		if repository.Address.Name() != address.Name() {
			return nil, ErrGitHostAccessInvalid
		}
		access.Repositories = append(access.Repositories, repository)
	}
	if row := read.setUp.GetHost(); len(row) != 0 {
		host, err := ParseGitHostConfirmed(row, settings)
		if err != nil {
			return nil, err
		}
		if host.HostName != address.HostName() {
			return nil, ErrGitHostAccessInvalid
		}
		access.Hosts = append(access.Hosts, host)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.last = read
	return access, nil
}

// None: no key is here. See gitHostAuthority.
func (self *gitHostCloudAuthority) Signer(ctx context.Context, keyId Id) (ssh.Signer, func(), error) {
	return nil, nil, ErrGitHostDevice
}

// See gitHostRemoteAuthority.
func (self *gitHostCloudAuthority) RemoteSigner(ctx context.Context, repository *GitHostRepository, program gitHostProgram, proof *gitHostProof) (gitHostRemoteSigner, error) {
	self.stateLock.Lock()
	last := self.last
	self.stateLock.Unlock()
	if last == nil {
		return nil, ErrGitHostAway
	}
	public, err := ssh.ParsePublicKey(last.setUp.GetPublicKey())
	if err != nil {
		return nil, ErrGitHostKeyUnusable
	}
	signer := &gitHostCloudSigner{ctx: ctx, cloud: self.cloud, deviceId: last.deviceId, public: public, proof: proof, address: repository.Address.Url(),
		sign: &protocol.GitHostSign{KeyId: repository.KeyId.Bytes(), Program: string(program)}}
	if program == gitHostReceivePack {
		if signer.sign.Approval = gitHostSpendApproval(ctx); signer.sign.Approval == nil {
			return nil, ErrGitHostPushNotApproved
		}
	}
	return signer, nil
}

// The person's key as one connection signs with it, on the device that has it. It signs once.
type gitHostCloudSigner struct {
	ctx      context.Context
	cloud    *gitHostCloud
	deviceId Id
	public   ssh.PublicKey
	proof    *gitHostProof
	address  string
	sign     *protocol.GitHostSign

	stateLock sync.Mutex
	asked     bool
	err       error
}

var _ ssh.MultiAlgorithmSigner = (*gitHostCloudSigner)(nil)

// The key's public half, as the device said it.
func (self *gitHostCloudSigner) PublicKey() ssh.PublicKey {
	return self.public
}

// What it signs by: an RSA key with SHA-2 alone.
func (self *gitHostCloudSigner) Algorithms() []string {
	if self.public.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{self.public.Type()}
}

// See ssh.Signer.
func (self *gitHostCloudSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	return self.SignWithAlgorithm(random, data, self.Algorithms()[0])
}

// Has the device sign this connection's login.
func (self *gitHostCloudSigner) SignWithAlgorithm(random io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.asked {
		return nil, errGitHostLogin
	}
	self.asked = true
	signature, err := func() (*ssh.Signature, error) {
		self.sign.Data, self.sign.Algorithm = data, algorithm
		self.sign.HostKey, self.sign.HostSignature = self.proof.read()
		result, err := self.cloud.ask(self.ctx, self.deviceId, &protocol.GitHostRequest{Address: self.address, Ask: &protocol.GitHostRequest_Sign{Sign: self.sign}})
		if err != nil {
			return nil, err
		}
		signature := &ssh.Signature{Format: algorithm, Blob: result.GetSignature()}
		if self.public.Verify(data, signature) != nil {
			return nil, ErrGitHostKeyUnusable
		}
		return signature, nil
	}()
	self.err = err
	return signature, err
}

// Why the device didn't sign, nil where it did or wasn't asked.
func (self *gitHostCloudSigner) failure() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}
