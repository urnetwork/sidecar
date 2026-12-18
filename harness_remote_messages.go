//go:build !ios_extension && !sidecar_http && !js

// A management read may use the currently verified record and its
// capture rules. The live model context is never a source of output.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// The response is content for the sponsor's UI. It cannot establish
// run authority, approve another action or become a model instruction.
type HarnessRemoteMessages struct {
	Agent     Id                  `json:"agent"`
	Run       Id                  `json:"run"`
	Writer    Id                  `json:"writer"`
	Untrusted bool                `json:"untrusted"`
	Messages  []*HarnessPiMessage `json:"messages"`
}

// Carry only identifiers across the vault read. A run cannot offer
// unrecorded, replaced or unredacted live text to its remote viewers.
func (self *harnessAgent) remoteMessageKeys(run Id) ([]string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.run == nil || self.run.Id() != run || self.leafNodeId == "" {
		return nil, false
	}
	keys := []string{self.leafNodeId}
	for _, node := range self.contextNodes {
		if node == nil || node.entry == nil || node.entry.Id() == "" {
			return nil, false
		}
		if message := node.entry.Message(); message != nil && (message.Role() == HarnessPiRoleUser || message.Role() == HarnessPiRoleAssistant) {
			keys = append(keys, node.entry.Id())
		}
	}
	return keys, true
}

// Rebuild each text block independently of attachments, call arguments,
// tool results, errors, private reasoning, opener metadata and UI input.
func harnessRemoteText(message *HarnessPiMessage, redactor *Redactor, secrets *SecretMatcher) *HarnessPiMessage {
	if message == nil || redactor == nil || secrets == nil {
		return nil
	}
	data := []byte(message.Text())
	if secrets.Matches(data) {
		data = []byte("[redacted]")
	}
	clean, _ := redactor.Redact(data)
	switch message.Role() {
	case HarnessPiRoleUser:
		return NewHarnessPiUserMessage(string(clean), nil, message.TimestampMs())
	case HarnessPiRoleAssistant:
		return NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(string(clean))}, Api: HarnessPiApi, TimestampMs: message.TimestampMs()})
	default:
		return nil
	}
}

// Read only the remote host's own verified and currently held session.
// Even on a continuation, other runs' contexts are not returned.
func (self *harnessAgent) remoteMessages(ctx context.Context, link HarnessAttachLink, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	native, ok := link.(*sshDeviceLink)
	if !ok || native == nil || native.grant == nil || native.grant.local == nil || command == nil || command.Type != HarnessRpcGetMessages || command.Origin == nil || command.Origin.Kind != HarnessOriginPerson {
		return nil, ErrHarnessRpcRefused
	}
	grant := native.grant
	core := grant.local.core
	if core == nil || grant.local.device != grant.target || grant.verify() != nil {
		return nil, ErrHarnessRpcRefused
	}
	row, open := self.manageListRow()
	if !open || row.Run == (Id{}) || !harnessSponsorPerson(link) && !sshJoinHolder(link, self, row.Run) {
		return nil, ErrHarnessRpcRefused
	}
	keys, live := self.remoteMessageKeys(row.Run)
	if !live {
		return nil, ErrHarnessRpcRefused
	}
	record, err := core.Record()
	if err != nil || record == nil || record.writer == nil || record.writer.sidecarId != grant.target {
		return nil, ErrHarnessRpcRefused
	}
	reader := record.SessionReader()
	vault, err := reader.VaultId()
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	view, err := reader.Open(ctx, vault, row.Run)
	if err != nil || view == nil || view.unheld || view.LogId != vault || view.RunId != row.Run {
		return nil, ErrHarnessRpcRefused
	}
	nodes, err := harnessNodesFromSessionView(view, grant.target)
	if err != nil || len(nodes) != len(view.Nodes) {
		return nil, ErrHarnessRpcRefused
	}
	byId := map[string]*HarnessPiEntry{}
	for i, node := range nodes {
		if node == nil || node.Entry == nil || node.Entry.Id() == "" || byId[node.Entry.Id()] != nil {
			return nil, ErrHarnessRpcRefused
		}
		read := view.Nodes[i]
		agent, bound := record.reader.sessionEntryAgent(view.LogId, read.EntryId)
		if read.WriterSidecarId != grant.target || !bound || agent != row.Id {
			return nil, ErrHarnessRpcRefused
		}
		byId[node.Entry.Id()] = node.Entry
	}
	if byId[keys[0]] == nil {
		return nil, ErrHarnessRpcRefused
	}
	spool, err := core.Spool()
	if err != nil || spool == nil || spool.Redactor() == nil {
		return nil, ErrHarnessRpcRefused
	}
	secrets, err := core.SecretMatcher()
	if err != nil || secrets == nil {
		return nil, ErrHarnessRpcRefused
	}
	answer := &HarnessRemoteMessages{Agent: row.Id, Run: row.Run, Writer: grant.target, Untrusted: true, Messages: []*HarnessPiMessage{}}
	for _, key := range keys[1:] {
		entry := byId[key]
		if entry == nil {
			return nil, ErrHarnessRpcRefused
		}
		projected := harnessRemoteText(entry.Message(), spool.Redactor(), secrets)
		if projected == nil {
			return nil, ErrHarnessRpcRefused
		}
		answer.Messages = append(answer.Messages, projected)
	}
	reply, err := NewHarnessRpcSuccess(command.Id, command.Type, answer)
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	encoded, err := reply.MarshalJSON()
	if err != nil || len(encoded) >= self.harness.settings.RpcLineByteCount {
		return nil, ErrHarnessRpcRefused
	}
	latest, open := self.remoteMessageKeys(row.Run)
	if !open || !slices.Equal(latest, keys) || grant.verify() != nil || ctx.Err() != nil {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Read the current agent's recorded text on a management channel. The
// ordinary session mode has a fixed agent and uses its own get_messages.
func (self *HarnessRemoteSession) ManagedMessages(ctx context.Context, agent Id) (*HarnessRemoteMessages, error) {
	if self == nil || agent == (Id{}) || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcGetMessages)
	if cmd.SetField("agent", agent.String()) != nil {
		return nil, ErrHarnessRpcRefused
	}
	reply, err := self.call(ctx, cmd, HarnessRpcGetMessages)
	if err != nil {
		return nil, err
	}
	result := &HarnessRemoteMessages{}
	native := self.codec.link.(*sshDeviceLink)
	if reply == nil || !reply.Success || json.Unmarshal(reply.Data, result) != nil || result.Writer != native.grant.target || result.Agent != agent || result.Run == (Id{}) || !result.Untrusted || result.Messages == nil || !self.allowed(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	return result, nil
}

// Add a signed summary only for the exact live unretired card, writer,
// agent and run. An absent or unverifiable summary leaves the row bare.
func harnessRemoteSummaries(ctx context.Context, link HarnessAttachLink, rows []HarnessManageAgent) {
	native, ok := link.(*sshDeviceLink)
	if !ok || !harnessSponsorPerson(link) {
		return
	}
	grant := native.grant
	core := grant.local.core
	if core == nil || grant.local.device != grant.target || grant.verify() != nil {
		return
	}
	client, err := core.AgentsClient()
	if err != nil {
		return
	}
	spool, err := core.Spool()
	if err != nil || spool == nil || spool.Redactor() == nil {
		return
	}
	secrets, err := core.SecretMatcher()
	if err != nil || secrets == nil {
		return
	}
	all, err := client.ReadAgents(ctx, nil)
	if err != nil || all == nil || ctx.Err() != nil || grant.verify() != nil {
		return
	}
	byId := map[Id]*HarnessManageAgent{}
	for i := range rows {
		byId[rows[i].Id] = &rows[i]
	}
	for _, read := range all.Agents {
		if read == nil || read.Card == nil || read.Card.AgentCardRead == nil || read.Card.Card == nil || read.Card.WriterSidecarId != grant.target {
			continue
		}
		card, status, summary := read.Card.Card, read.Status, read.Summary
		row := byId[card.AgentId]
		if row == nil || card.SidecarId != grant.target || card.Person() || card.IsRetired() || string(card.Name) != row.Name || status == nil || status.Status == nil || status.WriterSidecarId != grant.target || status.Status.RunId != row.Run || summary == nil || summary.Summary == nil || summary.Version == 0 || summary.WriterSidecarId != grant.target || len(summary.PassedOver) != 0 {
			continue
		}
		data := []byte(summary.Summary.Text)
		if secrets.Matches(data) {
			continue
		}
		clean, _ := spool.Redactor().Redact(data)
		row.Summary = &HarnessManageSummary{Text: string(clean), Writer: grant.target, Version: summary.Version, Untrusted: true}
	}
}
