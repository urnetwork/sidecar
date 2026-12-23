//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Join one live management channel to the existing signed inbox. The
// transport and the thread authenticate independently (QD-2086, QD-2087).
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// Resolve the target's current card at the name its host runs the agent under. A card's id is the name's own and stays
// across runs, so it is never the running agent's. Duplicate names and retired cards are unusable.
func (self *AgentsClient) managementAddress(ctx context.Context, target Id, agent string) (*AgentAddress, error) {
	name, err := ParseAgentName(agent, self.settings)
	if err != nil {
		return nil, err
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	rows, err := self.ReadAgents(ctx, &AgentsReadArgs{})
	if err != nil {
		return nil, err
	}
	var address *AgentAddress
	for _, row := range rows.Agents {
		card := row.Card.Card
		if card == nil || card.Name != name {
			continue
		}
		if address != nil || card.IsRetired() || card.Person() || card.SidecarId != target || row.Card.WriterSidecarId != target || len(row.Card.PassedOver) != 0 {
			return nil, ErrHarnessRpcRefused
		}
		address = &AgentAddress{MemberId: place.memberId, Name: card.Name, RepoId: card.AgentRepo}
	}
	if address == nil {
		return nil, ErrAgentCardAbsent
	}
	return address, nil
}

// Ask the host on this same link which name and run the agent holds now. No status has to stand: an agent that was only
// launched has written none, and a newer run's can still be waiting for its minute. Holds the link's request slot.
func (self *HarnessRemoteSession) managedRow(ctx context.Context, agent Id) (*HarnessManageAgent, error) {
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcGetState)
	if err := cmd.SetField("agent", agent.String()); err != nil {
		return nil, err
	}
	response, err := self.exchange(ctx, cmd)
	if err != nil {
		return nil, err
	}
	var row HarnessManageAgent
	if !response.Success || json.Unmarshal(response.Data, &row) != nil || row.Id != agent || row.Run == (Id{}) {
		return nil, ErrHarnessRpcRefused
	}
	return &row, nil
}

// Called only after acquiring the link's single request slot. The send
// is durable, so an ambiguous failure must never cause an automatic retry.
func (self *HarnessRemoteSession) publishManagement(ctx context.Context, cmd *HarnessRpcCommand, explicit *harnessManagementAddress) error {
	link, ok := self.codec.link.(*sshDeviceLink)
	var text string
	agent, err := ParseId(cmd.Agent())
	if !ok || !sshAgentManagement(link) || len(link.exchange) == 0 || link.grant.source.Id != link.grant.local.device ||
		err != nil || agent == (Id{}) || agent.String() != cmd.Agent() || len(cmd.fields) != 2 || !cmd.Decode("message", &text) || text == "" {
		return ErrHarnessRpcRefused
	}
	if explicit == nil && link.grant.paired() {
		// its agents' cards and inboxes are in its own island's store
		if err := self.signPairedText(ctx, link, cmd, agent, text); err != nil {
			return fmt.Errorf("the text for a paired device: %w", errors.Join(ErrHarnessRpcRefused, err))
		}
		return nil
	}
	if link.grant.local.core == nil {
		return ErrHarnessRpcRefused
	}
	requested := sshRequestedManagement(link)
	if requested != (explicit != nil) || requested && cmd.Type == HarnessRpcFollowUp {
		return ErrHarnessRpcRefused
	}
	refused := func(step string, err error) error {
		return fmt.Errorf("%s: %w", step, errors.Join(ErrHarnessRpcRefused, err))
	}
	client, err := link.grant.local.core.AgentsClient()
	if err != nil {
		return refused("this device's agents", err)
	}
	address := explicit
	if address == nil {
		row, err := self.managedRow(ctx, agent)
		if err != nil {
			if self.down() {
				// the link ended while it was asked, before the text went anywhere
				err = &harnessRemoteUnsent{err: err}
			}
			return refused("the agent's name and run there", err)
		}
		to, err := client.managementAddress(ctx, link.grant.target, row.Name)
		if err != nil {
			return refused("the agent's card", err)
		}
		address = &harnessManagementAddress{to: *to, run: row.Run}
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
	if err != nil {
		return refused("the signed message", err)
	}
	if sent == nil || sent.Message == nil || sent.Message.To == nil || *sent.Message.To != address.to || sent.Message.Body != text || sent.Message.Subject != subject ||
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
