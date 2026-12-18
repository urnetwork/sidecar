//go:build !ios_extension && !sidecar_http && !js

// Join one live management channel to the existing signed inbox. The
// transport and the thread authenticate independently (QD-2086, QD-2087).
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// The exchange hash and run identify the concrete receiver, including
// after a restart of the same agent or reconnection by the same person.
func harnessManagementSubject(mode string, agent, run Id, exchange []byte) string {
	key := sha256.New()
	key.Write([]byte("urnetwork-sidecar-v1/harness-thread\x00"))
	key.Write(exchange)
	key.Write(run[:])
	return "ur:manage:1:" + mode + ":" + agentCardIdText(agent) + ":" + hex.EncodeToString(key.Sum(nil)[:16])
}

// Bind the exact text carried by the command, without a newline or normalization.
func harnessManagementDigest(body string) string {
	d := sha256.Sum256([]byte(body))
	return hex.EncodeToString(d[:])
}

// Recover an exact command reference. Only the receiver's verified
// message can establish what the referenced path contains.
func harnessManagementReference(cmd *HarnessRpcCommand) (Id, string, string, bool) {
	var repo, path, digest string
	if !cmd.Decode("message_repo_id", &repo) || !cmd.Decode("message_path", &path) || !cmd.Decode("text_sha256", &digest) {
		return Id{}, "", "", false
	}
	id, err := parseAgentCardId(repo, "message_repo_id", false)
	thread, message, ok := ParseAgentMessagePath(path)
	bytes, de := hex.DecodeString(digest)
	if err != nil || !ok || AgentMessagePath(thread, message) != path || de != nil || len(bytes) != sha256.Size || hex.EncodeToString(bytes) != digest {
		return Id{}, "", "", false
	}
	return id, path, digest, true
}

// A caller with independent access to the exact address can use a
// requested grant without opening the sponsor's cards or status feed.
type harnessManagementAddress struct {
	to  AgentAddress
	run Id
}

// Resolve the current target from the enrolled member's verified card
// and status. Duplicate ids, retired cards and stale hosts are unusable.
func (self *AgentsClient) managementAddress(ctx context.Context, target, agent Id) (*harnessManagementAddress, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	rows, err := self.ReadAgents(ctx, &AgentsReadArgs{})
	if err != nil {
		return nil, err
	}
	var result *harnessManagementAddress
	for _, row := range rows.Agents {
		card := row.Card.Card
		if card == nil || card.AgentId != agent {
			continue
		}
		if result != nil || card.IsRetired() || card.Person() || card.SidecarId != target || row.Card.WriterSidecarId != target || len(row.Card.PassedOver) != 0 ||
			row.Status == nil || row.Status.Status == nil || row.Status.WriterSidecarId != target || len(row.Status.PassedOver) != 0 ||
			row.Status.Status.RunId == (Id{}) || row.Status.State == AgentStateOffline {
			return nil, ErrHarnessRpcRefused
		}
		result = &harnessManagementAddress{to: AgentAddress{MemberId: place.memberId, Name: card.Name, RepoId: card.AgentRepo}, run: row.Status.Status.RunId}
	}
	if result == nil {
		return nil, ErrHarnessRpcRefused
	}
	return result, nil
}

// Called only after acquiring the link's single request slot. The send
// is durable, so an ambiguous failure must never cause an automatic retry.
func (self *HarnessRemoteSession) publishManagement(ctx context.Context, cmd *HarnessRpcCommand, explicit *harnessManagementAddress) error {
	link, ok := self.codec.link.(*sshDeviceLink)
	var text string
	agent, err := ParseId(cmd.Agent())
	if !ok || !sshAgentManagement(link) || len(link.exchange) == 0 || link.grant.local.core == nil || link.grant.source.Id != link.grant.local.device ||
		err != nil || agent == (Id{}) || agent.String() != cmd.Agent() || len(cmd.fields) != 2 || !cmd.Decode("message", &text) || text == "" {
		return ErrHarnessRpcRefused
	}
	requested := sshRequestedManagement(link)
	if requested != (explicit != nil) || requested && cmd.Type == HarnessRpcFollowUp {
		return ErrHarnessRpcRefused
	}
	client, err := link.grant.local.core.AgentsClient()
	if err != nil {
		return ErrHarnessRpcRefused
	}
	address := explicit
	if address == nil {
		address, err = client.managementAddress(ctx, link.grant.target, agent)
		if err != nil {
			return ErrHarnessRpcRefused
		}
	} else {
		place, err := client.placeWithRepo()
		if err != nil || address.run == (Id{}) || address.to.MemberId == place.memberId || client.checkAddress(ctx, place, &address.to) != nil {
			return ErrHarnessRpcRefused
		}
		owner, live := place.authority.MemberOf(link.grant.target)
		if !live || owner != address.to.MemberId {
			return ErrHarnessRpcRefused
		}
	}
	subject := harnessManagementSubject(cmd.Type, agent, address.run, link.exchange)
	if _, _, _, valid := parseAgentManagementSubject(subject); !valid || !self.allowed(ctx) {
		return ErrHarnessRpcRefused
	}
	sent, err := client.Send(ctx, &AgentSendArgs{management: true, Person: true, ToAddress: &address.to, Subject: subject, Body: text})
	if err != nil || sent == nil || sent.Message == nil || sent.Message.To == nil || *sent.Message.To != address.to || sent.Message.Body != text || sent.Message.Subject != subject ||
		sent.Path != sent.Message.Path() || sent.Duplicate || !self.allowed(ctx) {
		return ErrHarnessRpcRefused
	}
	repo := sent.RepoId
	if requested {
		repo = sent.DepositRepoId
	}
	if repo == (Id{}) || cmd.SetField("message_repo_id", agentCardIdText(repo)) != nil || cmd.SetField("message_path", sent.Path) != nil || cmd.SetField("text_sha256", harnessManagementDigest(text)) != nil {
		return ErrHarnessRpcRefused
	}
	return nil
}

// Address only an independently known destination on a requested
// management grant. A receipt or link alone cannot resolve an address.
func (self *HarnessRemoteSession) ManageAddressedAgent(ctx context.Context, id, run Id, to AgentAddress, operation, text string) error {
	if self == nil || !sshRequestedManagement(self.codec.link) || text == "" || (operation != HarnessRpcPrompt && operation != HarnessRpcSteer) {
		return ErrHarnessRpcRefused
	}
	_, err := self.manageAgent(ctx, id, operation, text, &harnessManagementAddress{to: to, run: run})
	return err
}

// Only a successful watch-first handoff can acknowledge one matching
// command on this same live channel. No text survives in this receipt.
type harnessThreadReceipt struct {
	repo    Id
	path    string
	digest  string
	subject string
	push    Id
	trusted bool
}

// One link, one outstanding request. A command that cannot be matched to
// a current read disables further thread intake on this exchange.
type harnessThreadReceiver struct {
	server   *HarnessRpcServer
	link     *sshDeviceLink
	peer     Id
	client   *AgentsClient
	proof    *agentsManagementDeposit
	lock     sync.Mutex
	disabled bool
	receipt  *harnessThreadReceipt
}

// Observe current hosted agents on a carried person link. Always keep
// ordinary inbox delivery separate. A link without access to the inbox
// can still answer an authorized state query.
func (self *HarnessRpcServer) managementThreads(ctx context.Context, link HarnessAttachLink, peer Id) (*harnessThreadReceiver, func()) {
	none := func() {}
	native, ok := link.(*sshDeviceLink)
	if !ok || !sshAgentManagement(native) || native.grant.local.core == nil || native.grant.local.device != native.grant.target || len(native.exchange) == 0 ||
		!self.mayListAgents(ctx, link, peer) {
		return nil, none
	}
	client, err := native.grant.local.core.AgentsClient()
	if err != nil {
		return nil, none
	}
	receiver := &harnessThreadReceiver{server: self, link: native, peer: peer, client: client}
	if sshRequestedManagement(native) {
		receiver.proof = client.receiveManagementDeposit(peer)
	}
	end := func() { receiver.proof.close() }
	rows, err := client.ReadAgents(ctx, &AgentsReadArgs{})
	if err != nil {
		return receiver, end
	}
	var names []AgentName
	for _, row := range rows.Agents {
		card := row.Card.Card
		if card != nil && card.SidecarId == native.grant.target && card.SidecarId == row.Card.WriterSidecarId && !card.IsRetired() && !card.Person() {
			names = append(names, card.Name)
		}
	}
	if len(names) == 0 {
		return receiver, end
	}
	watch, err := client.Watch(ctx, &AgentWatchArgs{Agents: names, management: receiver.observe})
	if err != nil {
		return receiver, end
	}
	return receiver, func() { watch.Close(); end() }
}

// Ignore other channels before resolving a thread. Recheck the signed
// source and actual stored message inside the shared delivery lock.
func (self *harnessThreadReceiver) observe(ctx context.Context, read *AgentMessageRead) {
	if read == nil || read.Message == nil || read.Trust == nil || read.Trust.Sender.SidecarId != self.peer && !self.proof.matchesLocation(read.RepoId, read.Message.Path()) {
		return
	}
	mode, id, _, ok := parseAgentManagementSubject(read.Message.Subject)
	if !ok {
		return
	}
	agent, ok := self.server.harness.agentOf(id)
	if !ok || agent == nil {
		return
	}
	row, open := agent.manageListRow()
	if !open || read.Message.Subject != harnessManagementSubject(mode, row.Id, row.Run, self.link.exchange) {
		return
	}
	self.take(ctx, agent, read.RepoId, read.Message.Path(), nil)
}

// A successful durable claim precedes handoff. A failed write, an
// interrupted dispatch or a second claim never authorizes a retry.
func (self *agentsStoreTaken) claimManagement(agent AgentName, thread AgentThreadId, id AgentMessageId) bool {
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	taken, err := self.readWithLock(agent, thread)
	return err == nil && !taken[id.String()] && self.takeWithLock(agent, thread, id, false) == nil
}

// A receipt is useful only while this original caller is authorized
// and the same run is still open.
func (self *harnessThreadReceiver) current(ctx context.Context, agent *harnessAgent, row HarnessManageAgent) bool {
	if !sshAgentManagement(self.link) || !self.server.mayListAgents(ctx, self.link, self.peer) {
		return false
	}
	active, ok := self.server.harness.agentOf(row.Id)
	if !ok || active != agent {
		return false
	}
	now, open := agent.manageListRow()
	return open && now.Run == row.Run && now.Id == row.Id && row.Run != (Id{})
}

// A disagreement never permits another handoff, even if the first
// delivery already started while the command was in transit.
func (self *harnessThreadReceiver) conflict(ctx context.Context, agent *harnessAgent, repo Id) {
	self.disabled = true
	self.receipt = nil
	self.client.alarmSidecar(repo, self.peer, SidecarRecordAlarmBadEntry)
	if run := agent.Run(); run != nil {
		if err := run.Taint(ctx, RunTaintUntrustedData); err != nil {
			agent.Abort()
		}
	}
}

// Resolve the current writer and the first immutable message, never a
// replaced version. A remote locator alone cannot choose a readable repo.
func (self *harnessThreadReceiver) verified(ctx context.Context, row HarnessManageAgent, repo Id, path string) (*AgentMessageRead, bool) {
	thread, id, ok := ParseAgentMessagePath(path)
	if !ok || path != AgentMessagePath(thread, id) {
		return nil, false
	}
	place, err := self.client.placeWithRepo()
	if err != nil || place.sidecarId != self.link.grant.target {
		return nil, false
	}
	recipient, err := self.client.managementAddress(ctx, place.sidecarId, row.Id)
	if err != nil || recipient.run != row.Run {
		return nil, false
	}
	name := recipient.to.Name
	inbox, err := self.client.AgentRepo(ctx, name)
	if err != nil || inbox != repo || repo == (Id{}) {
		return nil, false
	}
	requested := sshRequestedManagement(self.link)
	if requested && !self.proof.matchesLocation(repo, path) {
		if _, err := self.client.IngestDeposits(ctx, &AgentIngestArgs{Agents: []AgentName{name}}); err != nil {
			return nil, false
		}
	}
	actual, err := self.client.Thread(ctx, repo, thread)
	if err != nil || actual.Closed {
		return nil, false
	}
	for _, read := range actual.Messages {
		if read == nil || read.Message == nil || read.Message.Id != id {
			continue
		}
		m := read.Message
		trust := read.Trust
		mode, agent, _, valid := parseAgentManagementSubject(m.Subject)
		if !valid || agent != row.Id || m.Subject != harnessManagementSubject(mode, row.Id, row.Run, self.link.exchange) ||
			m.Path() != path || read.RepoId != repo || read.PushId == (Id{}) || read.Version == 0 || len(read.Rewritten) != 0 ||
			!m.From.Person || m.To == nil || *m.To != recipient.to || m.Kind != AgentMessageKindMessage || m.Body == "" ||
			trust == nil || trust.Sender.AgentId != nil || !trust.FromVerified || trust.Sender.MemberId != m.From.MemberId ||
			!place.authority.UntaggedConsented(self.peer, m.From.MemberId) {
			return nil, false
		}
		if requested {
			if mode == HarnessRpcFollowUp || m.From.MemberId == place.memberId || !trust.Deposited || !trust.Taints() ||
				read.SignerSidecarId != place.sidecarId || !self.proof.holds(repo, m, self.client.settings) {
				return nil, false
			}
		} else if m.From.MemberId != place.memberId || trust.Deposited || trust.Sender.SidecarId != self.peer || read.SignerSidecarId != self.peer {
			return nil, false
		}
		return read, true
	}
	return nil, false
}

// The command and watch paths share one decision. The only positive
// repeat is a matching command catching up to an acknowledged watch.
func (self *harnessThreadReceiver) take(ctx context.Context, agent *harnessAgent, repo Id, path string, command *HarnessRpcCommand) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	row, open := agent.manageListRow()
	if self.disabled || !open || !self.current(ctx, agent, row) {
		return false
	}
	read, ok := self.verified(ctx, row, repo, path)
	if !ok {
		// Never allow a command refusal to turn into a prompt on a later pass.
		if command != nil {
			if self.receipt != nil {
				self.conflict(ctx, agent, repo)
			}
			self.disabled = true
		}
		return false
	}
	m := read.Message
	mode, _, _, _ := parseAgentManagementSubject(m.Subject)
	receipt := harnessThreadReceipt{repo: repo, path: path, digest: harnessManagementDigest(m.Body), subject: m.Subject, push: read.PushId, trusted: read.Trust.Class == AgentMessageTrustPerson}
	if command != nil {
		var body string
		receivedRepo, receivedPath, digest, valid := harnessManagementReference(command)
		if !valid || receivedRepo != repo || receivedPath != path || command.Type != mode || command.Agent() != row.Id.String() || !command.Decode("message", &body) ||
			body != m.Body || digest != receipt.digest {
			self.conflict(ctx, agent, repo)
			return false
		}
	}
	if previous := self.receipt; previous != nil && previous.repo == repo && previous.path == path {
		if *previous != receipt {
			self.conflict(ctx, agent, repo)
			return false
		}
		if command == nil {
			return false
		}
		self.receipt = nil
		self.proof.clear()
		return self.current(ctx, agent, row)
	}
	if command != nil && self.receipt != nil {
		self.conflict(ctx, agent, repo)
		return false
	}
	store := &agentsStoreTaken{client: self.client}
	if !self.current(ctx, agent, row) || !store.claimManagement(m.To.Name, m.Thread, m.Id) || !self.current(ctx, agent, row) {
		return false
	}
	local := NewHarnessRpcCommand("", mode)
	local.Origin = self.link.Header().Origin
	if !receipt.trusted {
		if !sshRequestedManagement(self.link) {
			self.client.alarmSidecar(repo, self.peer, SidecarRecordAlarmBadEntry)
		}
		local.Origin = HarnessUnknownOrigin("member device " + self.peer.String())
	}
	if local.SetField("message", m.Body) != nil || !self.current(ctx, agent, row) {
		return false
	}
	response, err := agent.remoteSessionCommand(ctx, local)
	if err != nil || response == nil || !response.Success || !self.current(ctx, agent, row) {
		return false
	}
	if command == nil {
		self.receipt = &receipt
	} else {
		self.proof.clear()
	}
	return true
}
