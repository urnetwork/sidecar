//go:build !ios_extension && !sidecar_http

// A person's SSH key for their agents on a cloud computer (DESIGN-THIRD-PASS.md entry 6, §57; owner decisions 1146, 1147,
// 1593): the key stays on the person's own devices, and each of them answers GIT_HOST for the enclaves that work for
// them. git_host_cloud.go is the enclave's side.
//
//	who        a standing agents' enclave whose sponsor is this device's person, by the session's own identity. No other
//	           sidecar gets an answer, and none learns whether there is a list
//	read       one repository at a time: its row and its host's keys as the person has them, the public half of its key,
//	           and the name and email for commits. For one that isn't open to cloud computers the row alone, which the
//	           enclave asks the person about
//	sign       one SSH login, never bytes that say anything else: for a repository that the list opens to cloud
//	           computers, as the user of its row and with its key, on a connection that the host itself has signed with a
//	           key pinned for it. So the signature opens that one connection, to that host, and nothing else
//	push       a login for git-receive-pack carries the person's yes: the request as they saw it and their decision,
//	           held here to the same rules as at the gate that asked, for this repository, and used a few times at most
//	allow      a repository is put on the list, or opened to cloud computers, by the person's yes to exactly that
//	limit      so many asks and signatures for one enclave in a while
//
// SSH signs a user, a key and a connection, and names no repository, program or ref. Which repository a login is used
// for, what runs there and which refs a push moves is held by the enclave's daemon, which is measured and stands outside
// the agents' container; an agent there has neither this RPC nor a signature.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const gitHostDeviceComponentName = "git-host-device"

var (
	// One enclave asked too often.
	ErrGitHostTooMany = errors.New("git: a cloud computer asked for the SSH key too often; try again in a few minutes")
	// An ask that isn't one connection to the repository's own host.
	errGitHostLogin = errors.New("git: not a login to the repository's host")
)

// The most decisions one approval of a push brings.
const gitHostApprovalDecisionCount = 8

// Serves GIT_HOST on every Sidecar that has the person's setup.
func init() {
	registerComputeComponent(gitHostDeviceComponentName, newSidecarGitHostDeviceServer, nil)
}

// What the server works with.
type gitHostDeviceServerArgs struct {
	Setup func() (*GitHostSetup, error)
	// This device's person where peerId is an agents' enclave of theirs that stands now, with the state their approvals
	// are held to; an error for any other peer.
	Sponsored func(peerId Id) (memberId Id, states SpendState, err error)
	Settings  *GitHostSettings
	Clock     Clock
	Log       Logger
}

// What one enclave asked for since a time.
type gitHostDeviceAsks struct {
	since     time.Time
	askCount  int
	signCount int
}

// How often a yes was used, and until when its approval can be.
type gitHostDeviceUse struct {
	until time.Time
	count int
}

// The device's side of GIT_HOST: see the file header.
type gitHostDeviceServer struct {
	args *gitHostDeviceServerArgs

	stateLock sync.Mutex
	// by enclave, each forgotten with its window
	asked map[Id]*gitHostDeviceAsks
	// by approval, each forgotten once it can't be used
	uses map[Id]*gitHostDeviceUse
}

// A server over args.
func newGitHostDeviceServer(args *gitHostDeviceServerArgs) *gitHostDeviceServer {
	return &gitHostDeviceServer{args: args, asked: map[Id]*gitHostDeviceAsks{}, uses: map[Id]*gitHostDeviceUse{}}
}

// The server of a Sidecar, attached to each of its client generations.
func newSidecarGitHostDeviceServer(sidecar *Sidecar) (*gitHostDeviceServer, error) {
	server := newGitHostDeviceServer(&gitHostDeviceServerArgs{
		Setup: sidecar.GitHostSetup, Sponsored: sidecar.gitHostSponsored, Settings: DefaultGitHostSettings(), Clock: sidecar.clock, Log: sidecar.log,
	})
	if _, err := sidecar.AddComponent(server); err != nil {
		return nil, err
	}
	return server, nil
}

// See gitHostDeviceServerArgs.Sponsored: this device and the enclave stand, neither they nor the person are suspended, and
// this device has the person's consent.
func (self *Sidecar) gitHostSponsored(peerId Id) (Id, SpendState, error) {
	state, err := self.enclaveDaemonState()
	if err != nil {
		return Id{}, nil, err
	}
	identity := self.Identity()
	if identity == nil {
		return Id{}, nil, ErrSidecarNoIdentity
	}
	now := self.clock.Now().UnixMilli()
	own, standing := state.standingSidecar(identity.SidecarId, now)
	memberId, isMember := configRowMember(own)
	if !standing || !isMember || own.GetEphemeral() || configRowEnclave(own) {
		return Id{}, nil, ErrGitHostDevice
	}
	row, standing := state.standingSidecar(peerId, now)
	enclave, isEnclave := ConfigRowEnclaveAdmission(row)
	if !standing || !isEnclave || !enclave.Agents || enclave.MemberId != memberId {
		return Id{}, nil, ErrGitHostDevice
	}
	for _, subjectId := range []Id{peerId, memberId, identity.SidecarId} {
		if state.Suspended(subjectId) {
			return Id{}, nil, ErrGitHostDevice
		}
	}
	acl, err := state.Acl()
	if err != nil {
		return Id{}, nil, err
	}
	if !acl.ConsentedFor(identity.SidecarId, memberId) {
		return Id{}, nil, ErrGitHostDevice
	}
	states, err := NewConfigSpendState(state, false)
	if err != nil {
		return Id{}, nil, err
	}
	return memberId, states, nil
}

// See SidecarComponent.
func (self *gitHostDeviceServer) Name() string {
	return gitHostDeviceComponentName
}

// Serves GIT_HOST on the generation's dispatcher until env.Ctx ends. See SidecarComponent.
func (self *gitHostDeviceServer) Attach(env *SidecarEnv) error {
	if env == nil || env.Subprotocol == nil {
		return errors.New("git hosts: the generation's dispatcher")
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_GIT_HOST, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Nothing runs between asks. See SidecarComponent.
func (self *gitHostDeviceServer) Close() {
}

// One ask: see the file header. PERMISSION_DENIED for a peer that isn't the person's enclave says nothing else; what the
// person's setup refuses is said by its code (gitHostWireRefusals).
func (self *gitHostDeviceServer) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	denied := &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "not an enclave of this device's person"}
	if request.Peer == nil || request.Peer.Restricted {
		return nil, denied
	}
	enclaveId := request.Peer.SidecarId
	memberId, states, err := self.args.Sponsored(enclaveId)
	if err != nil {
		return nil, denied
	}
	ask := &protocol.GitHostRequest{}
	if err := proto.Unmarshal(request.Body, ask); err != nil || len(ask.ProtoReflect().GetUnknown()) != 0 || !gitHostOneAsk(ask) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "the ask does not read"}
	}
	result, err := self.answer(ctx, &gitHostDeviceAsk{GitHostRequest: ask, enclaveId: enclaveId, memberId: memberId, states: states})
	if err != nil {
		code := gitHostWireCode(err)
		if code == "" {
			if self.args.Log.V(1).Enabled() {
				self.args.Log.Infof("[git]an ask of a cloud computer could not be answered")
			}
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "this device can't answer now"}
		}
		result = &protocol.GitHostResult{Refusal: code}
	}
	return proto.Marshal(result)
}

// Whether a request asks for one thing alone, so that none is counted or checked as another.
func gitHostOneAsk(request *protocol.GitHostRequest) bool {
	count := 0
	for _, set := range []bool{request.GetRead() != nil, request.GetSign() != nil, request.GetAllow() != nil} {
		if set {
			count++
		}
	}
	return count == 1
}

// One ask with who asked.
type gitHostDeviceAsk struct {
	*protocol.GitHostRequest
	enclaveId Id
	memberId  Id
	states    SpendState
}

// Answers an ask of the person's own enclave.
func (self *gitHostDeviceServer) answer(ctx context.Context, ask *gitHostDeviceAsk) (*protocol.GitHostResult, error) {
	setup, err := self.args.Setup()
	if err != nil {
		return nil, err
	}
	memberId, err := setup.member(gitHostActUse)
	if err != nil {
		return nil, err
	}
	if memberId != ask.memberId {
		return nil, ErrGitHostDevice
	}
	if !self.admit(ask.enclaveId, ask.GetSign() != nil) {
		return nil, ErrGitHostTooMany
	}
	if err := setup.Allowed(ctx); err != nil {
		return nil, err
	}
	var address *GitHostAddress
	if ask.GetAddress() != "" || ask.GetRead() == nil {
		if address, err = ParseGitHostAddress(ask.GetAddress(), setup.hosts, setup.settings); err != nil {
			return nil, err
		}
	}
	switch {
	case ask.GetRead() != nil:
		setUp, err := self.read(ctx, setup, memberId, address, ask.GetRead())
		return &protocol.GitHostResult{SetUp: setUp}, err
	case ask.GetSign() != nil:
		signature, err := self.sign(ctx, setup, address, ask)
		return &protocol.GitHostResult{Signature: signature}, err
	case ask.GetAllow() != nil:
		return &protocol.GitHostResult{}, self.allow(ctx, setup, address, ask)
	}
	return nil, errGitHostLogin
}

// Whether the enclave may ask, and be signed for, once more.
func (self *gitHostDeviceServer) admit(enclaveId Id, signs bool) bool {
	now := self.args.Clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, asked := range self.asked {
		if self.args.Settings.CloudWindow <= now.Sub(asked.since) {
			delete(self.asked, id)
		}
	}
	asked := self.asked[enclaveId]
	if asked == nil {
		asked = &gitHostDeviceAsks{since: now}
		self.asked[enclaveId] = asked
	}
	if self.args.Settings.CloudAskCount <= asked.askCount || signs && self.args.Settings.CloudSignCount <= asked.signCount {
		return false
	}
	asked.askCount += 1
	if signs {
		asked.signCount += 1
	}
	return true
}

// What the person set up for one repository, or without one their name and email alone.
func (self *gitHostDeviceServer) read(ctx context.Context, setup *GitHostSetup, memberId Id, address *GitHostAddress, ask *protocol.GitHostRead) (*protocol.GitHostSetUp, error) {
	setUp := &protocol.GitHostSetUp{}
	person, err := setup.Person(ctx)
	if err != nil && !errors.Is(err, ErrGitHostAccessInvalid) {
		return nil, err
	}
	if person != nil {
		setUp.PersonName, setUp.PersonEmail = person.Name, person.Email
	} else if err == nil && ask.GetPersonWanted() {
		setup.WantPerson()
	}
	if address == nil {
		return setUp, err
	}
	access, err := setup.Access(ctx, address)
	if err != nil {
		return nil, err
	}
	if host := access.host(address.HostName()); host != nil {
		if setUp.Host, err = json.Marshal(host); err != nil {
			return nil, err
		}
	}
	repository := access.Repository(address.Name())
	if repository == nil || !repository.CloudComputers {
		if err := setup.cloudReady(ctx, access, address); err != nil {
			if setUp.NotReady = gitHostWireCode(err); setUp.NotReady == "" {
				return nil, err
			}
		}
	}
	if repository == nil {
		return setUp, nil
	}
	if setUp.Repository, err = json.Marshal(repository); err != nil || !repository.CloudComputers {
		return setUp, err
	}
	entry, err := setup.key(ctx, repository.KeyId, memberId)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrGitHostNoKey
	}
	if !entry.Here {
		setup.poke()
		return nil, ErrGitHostKeyWaiting
	}
	public, err := entry.Record.PublicKey()
	if err != nil {
		return nil, err
	}
	setUp.PublicKey = public.Marshal()
	return setUp, nil
}

// Whether a yes to a repository would open it to a cloud computer: its host's key is known, and there is one SSH key for
// it. The host's port has its way out there or not, which that computer finds.
func (self *GitHostSetup) cloudReady(ctx context.Context, access *GitHostAccess, address *GitHostAddress) error {
	if gitHostNamed(self.hosts, address.Host) == nil && len(access.pins(address.HostName())) == 0 {
		return ErrGitHostKeyUnknown
	}
	if access.Repository(address.Name()) != nil {
		return nil
	}
	_, err := self.keyFor(ctx, address)
	return err
}

// What an SSH client signs to log in with a key (RFC 4252 §7).
type gitHostLogin struct {
	Session   []byte
	Type      byte
	User      string
	Service   string
	Method    string
	Signed    bool
	Algorithm string
	PublicKey []byte
}

// Reads what is to be signed: a login with a key to a connection's one service, and nothing beside it.
func parseGitHostLogin(data []byte) (*gitHostLogin, error) {
	login := &gitHostLogin{}
	if err := ssh.Unmarshal(data, login); err != nil || !bytes.Equal(ssh.Marshal(login), data) {
		return nil, errGitHostLogin
	}
	// SSH_MSG_USERAUTH_REQUEST; a connection's id is a hash of 32, 48 or 64 bytes
	if login.Type != 50 || login.Service != "ssh-connection" || login.Method != "publickey" || !login.Signed || !slices.Contains([]int{32, 48, 64}, len(login.Session)) {
		return nil, errGitHostLogin
	}
	return login, nil
}

// Whether the host itself made the connection: its key is one of pins, and it signed the connection's id with it.
func gitHostLoginHost(login *gitHostLogin, hostName string, pins []GitHostKeyPin, hostKey []byte, hostSignature []byte) error {
	key, err := ssh.ParsePublicKey(hostKey)
	if err != nil {
		return errGitHostLogin
	}
	if err := gitHostKeyCallback(hostName, pins)(hostName, nil, key); err != nil {
		return err
	}
	signature := &ssh.Signature{}
	if err := ssh.Unmarshal(hostSignature, signature); err != nil || len(signature.Rest) != 0 {
		return errGitHostLogin
	}
	if !slices.Contains(gitHostKeyAlgorithms([]GitHostKeyPin{{Type: key.Type()}}), signature.Format) || key.Verify(login.Session, signature) != nil {
		return errGitHostLogin
	}
	return nil
}

// Signs one login to the repository's host, as the file header says.
func (self *gitHostDeviceServer) sign(ctx context.Context, setup *GitHostSetup, address *GitHostAddress, ask *gitHostDeviceAsk) ([]byte, error) {
	asked := ask.GetSign()
	access, err := setup.Access(ctx, address)
	if err != nil {
		return nil, err
	}
	repository := access.Repository(address.Name())
	if repository == nil || !repository.CloudComputers || !bytes.Equal(repository.KeyId.Bytes(), asked.GetKeyId()) {
		// never on the list, or changed since the enclave read it
		return nil, ErrGitHostAsk
	}
	login, err := parseGitHostLogin(asked.GetData())
	if err != nil {
		return nil, err
	}
	if login.User != repository.Address.User || login.Algorithm != asked.GetAlgorithm() {
		return nil, errGitHostLogin
	}
	hostName := repository.Address.HostName()
	pins := access.pins(hostName)
	if known := gitHostNamed(setup.hosts, repository.Address.Host); known != nil {
		pins = known.HostKeys
	}
	if err := gitHostLoginHost(login, hostName, pins, asked.GetHostKey(), asked.GetHostSignature()); err != nil {
		return nil, err
	}
	switch gitHostProgram(asked.GetProgram()) {
	case gitHostUploadPack:
	case gitHostReceivePack:
		if err := self.approvedPush(asked.GetApproval(), ask, repository.Address.Name()); err != nil {
			return nil, err
		}
	default:
		return nil, errGitHostLogin
	}

	signer, release, err := setup.Signer(ctx, repository.KeyId)
	if err != nil {
		return nil, err
	}
	defer release()
	if signer, err = gitHostClientSigner(signer); err != nil {
		return nil, err
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), login.PublicKey) {
		return nil, errGitHostLogin
	}
	algorithms := []string{signer.PublicKey().Type()}
	if multiple, ok := signer.(ssh.MultiAlgorithmSigner); ok {
		algorithms = multiple.Algorithms()
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok || !slices.Contains(algorithms, login.Algorithm) {
		return nil, errGitHostLogin
	}
	signature, err := algorithmSigner.SignWithAlgorithm(rand.Reader, asked.GetData(), login.Algorithm)
	if err != nil || signature.Format != login.Algorithm || len(signature.Rest) != 0 {
		return nil, ErrGitHostKeyUnusable
	}
	return signature.Blob, nil
}

// Holds the person's yes to a push of this repository, and counts its use.
func (self *gitHostDeviceServer) approvedPush(approval *protocol.GitHostApproval, ask *gitHostDeviceAsk, name string) error {
	request, budget, err := self.approved(approval, ask, SidecarActionGitPush)
	if err != nil {
		return err
	}
	push, err := parseGitPush(request.Action.Action.GetDeviceAction())
	if err != nil || push.Repository != name {
		return ErrGitHostPushNotApproved
	}
	if !self.use(budget, self.args.Settings.CloudPushSignCount) {
		return ErrGitHostPushNotApproved
	}
	return nil
}

// Counts one more use of a yes, which has count of them. Answers whether it had one left.
func (self *gitHostDeviceServer) use(budget *SpendBudget, count int) bool {
	now := self.args.Clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, used := range self.uses {
		if used.until.Before(now) {
			delete(self.uses, id)
		}
	}
	used := self.uses[budget.ApprovalId]
	if used == nil {
		// it stays past the skew that a decision is still taken in
		used = &gitHostDeviceUse{until: time.UnixMilli(budget.NotAfterMillis).Add(2 * DefaultSpendSettings().DecisionSkew)}
		self.uses[budget.ApprovalId] = used
	}
	if count <= used.count {
		return false
	}
	used.count += 1
	return true
}

// Holds a yes that an enclave brings as its own gate did: the request is that enclave's and of this kind, and each
// decision is the person's own to exactly this request, spendable now under this device's state of the network. One of
// those who decided is this device's person, whose key and list it is.
func (self *gitHostDeviceServer) approved(approval *protocol.GitHostApproval, ask *gitHostDeviceAsk, kind SidecarActionKind) (*StoredApprovalRequest, *SpendBudget, error) {
	if len(approval.GetDecisions()) == 0 || gitHostApprovalDecisionCount < len(approval.GetDecisions()) {
		return nil, nil, ErrGitHostPushNotApproved
	}
	request, err := ParseStoredApprovalRequest(approval.GetRequest())
	if err != nil || SidecarActionKind(request.Action.Action.GetKind()) != kind || recordIdOf(request.Request.GetRequesterSidecarId()) != ask.enclaveId {
		return nil, nil, ErrGitHostPushNotApproved
	}
	decisions := []*StoredApprovalDecision{}
	for _, stored := range approval.GetDecisions() {
		decision, err := ParseStoredApprovalDecision(stored)
		if err != nil || !decision.Binds(request) || !approvalPersonDecision(decision) {
			return nil, nil, ErrGitHostPushNotApproved
		}
		decisions = append(decisions, decision)
	}
	budget, err := SpendableSet(decisions, &SpendInput{Action: request.Action, Spender: ask.enclaveId, Now: self.args.Clock.Now()}, ask.states, DefaultSpendSettings())
	if err != nil || !slices.Contains(budget.ApproverMemberIds, ask.memberId) {
		return nil, nil, ErrGitHostPushNotApproved
	}
	return request, budget, nil
}

// Does to the person's list what they said yes to, once: a repository that they take off the list again stays off it.
func (self *gitHostDeviceServer) allow(ctx context.Context, setup *GitHostSetup, address *GitHostAddress, ask *gitHostDeviceAsk) error {
	request, budget, err := self.approved(ask.GetAllow().GetApproval(), ask, SidecarActionGitRepositoryUse)
	if err != nil {
		return ErrGitHostAsk
	}
	use, err := parseGitRepositoryUse(request.Action.Action.GetDeviceAction())
	if err != nil || use.Repository != address.Name() {
		return ErrGitHostAsk
	}
	switch use.Reason {
	case GitHostAskFirst:
		// the card named the path, where the host may take it for another repository than the name's own
		named := gitHostNameAddress(use.Repository, setup.settings)
		if named == nil || gitHostNamed(setup.hosts, address.Host) == nil && address.Path != named.Path && address.Path != use.Path {
			return ErrGitHostAsk
		}
	case GitHostAskCloud:
		access, err := setup.Access(ctx, address)
		if err != nil {
			return err
		}
		if access.Repository(use.Repository) == nil {
			// it was taken off the list since
			return ErrGitHostAsk
		}
	default:
		return ErrGitHostAsk
	}
	if !self.use(budget, 1) {
		return ErrGitHostAsk
	}
	return setup.Allow(ctx, address, use.Reason)
}
