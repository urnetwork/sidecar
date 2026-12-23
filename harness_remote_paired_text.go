//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's text for an agent of a paired device's Harness (DESIGN-COMPUTE §12.5's Between paired devices, §7.10;
// DESIGN §8's D-ACL-29). Two paired islands share no agents repo, so no stored message can carry the text and its proof
// (QD-2086): it goes over the management link alone, each one signed by the sending device's identity key, both halves,
// for that link, operation, agent, run, place in the link and exact text.
//
//	text_seq     the text's place among this link's, from 1: the receiver takes each place once and none before it
//	text_signed  a Signed HarnessAttachOrigin of the carried person, its exchange hash the digest below
//
// The signature confers nothing: the receiver takes it only on a link its own config holds with a paired device, whose
// management it authorizes again. A link between devices of one store takes the stored message alone, and refuses this.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Separates a text's digest from every other exchange hash an attach origin is signed over.
const harnessPairedTextLabel = "urnetwork-sidecar-v1/harness-paired-text\x00"

// What a text's signature binds in place of the link's exchange hash. Each part has a fixed length or its length.
func harnessPairedTextExchange(exchange []byte, mode string, agent Id, run Id, seq uint64, text string) []byte {
	digest := sha256.Sum256([]byte(text))
	hash := sha256.New()
	hash.Write([]byte(harnessPairedTextLabel))
	for _, part := range [][]byte{exchange, []byte(mode)} {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		hash.Write(part)
	}
	hash.Write(agent.Bytes())
	hash.Write(run.Bytes())
	hash.Write(binary.BigEndian.AppendUint64(nil, seq))
	hash.Write(digest[:])
	return hash.Sum(nil)
}

// The text's place and signature, false for a command that carries anything else beside its agent and text.
func harnessPairedText(cmd *HarnessRpcCommand) (seq uint64, signed []byte, ok bool) {
	if len(cmd.fields) != 4 || !cmd.Decode("text_seq", &seq) || !cmd.Decode("text_signed", &signed) {
		return 0, nil, false
	}
	return seq, signed, seq != 0 && len(signed) != 0
}

// Signs the command's text for the run the paired device's agent holds now, as this link's next. Holds the link's
// request slot.
func (self *HarnessRemoteSession) signPairedText(ctx context.Context, link *sshDeviceLink, cmd *HarnessRpcCommand, agent Id, text string) error {
	if link.signText == nil || sshRequestedManagement(link) {
		return ErrHarnessRpcRefused
	}
	row, err := self.managedRow(ctx, agent)
	if err != nil {
		return err
	}
	link.textSeq += 1
	signed, err := link.signText(harnessPairedTextExchange(link.exchange, cmd.Type, agent, row.Run, link.textSeq, text))
	if err != nil {
		return err
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	if cmd.SetField("text_seq", link.textSeq) != nil || cmd.SetField("text_signed", data) != nil || !self.allowed(ctx) {
		return ErrHarnessRpcRefused
	}
	return nil
}

// Whether the command carries a text the paired device at the link's other end signed for exactly this run and place,
// which is then taken, whatever becomes of the text.
func (self *sshDeviceLink) takePairedText(cmd *HarnessRpcCommand, row HarnessManageAgent) (string, bool) {
	grant := self.grant
	if !sshAgentManagement(self) || sshRequestedManagement(self) || grant.enclave != nil || grant.login != "" ||
		grant.target != grant.local.device || row.Run == (Id{}) || cmd.Agent() != row.Id.String() {
		return "", false
	}
	if state, _ := grant.local.registry.current(); state == nil || !configRowPaired(state.SidecarRow(grant.source.Id)) {
		return "", false
	}
	var text string
	seq, data, ok := harnessPairedText(cmd)
	if !ok || !cmd.Decode("message", &text) || text == "" {
		return "", false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(data, signed) != nil || len(signed.ProtoReflect().GetUnknown()) != 0 {
		return "", false
	}
	if canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(signed); err != nil || !bytes.Equal(canonical, data) {
		return "", false
	}
	header, err := VerifyHarnessAttachOrigin(signed, grant.identity, &HarnessAttachExpect{
		NetworkId: grant.local.network, SidecarId: grant.source.Id, DeviceSidecarId: grant.target,
		ExchangeHash: harnessPairedTextExchange(self.exchange, cmd.Type, row.Id, row.Run, seq, text),
	})
	if err != nil || header.SidecarId != grant.source.Id || header.Mode != HarnessAttachModeCarried ||
		header.Origin == nil || *header.Origin != *HarnessPersonOrigin() {
		return "", false
	}
	self.textLock.Lock()
	defer self.textLock.Unlock()
	if seq <= self.textSeq {
		return "", false
	}
	self.textSeq = seq
	return text, true
}
