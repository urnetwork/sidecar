//go:build !ios_extension && !sidecar_http && !js

// Check receiver access to block secrets and limit the fields released in a reply.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Only a receiving device may open the block secret.
func TestMailBlockSecretOnlyReceiversOpen(t *testing.T) {
	ctx := context.Background()
	world := newTestDeviceSealWorld(t)
	member, mailbox := NewId(), NewId()
	writer := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	receiver := world.device(nil)
	audit := world.device(&testDeviceSealDeviceArgs{readOnly: true})
	repo := world.newRepo(member)
	key := bytes.Repeat([]byte{42}, 32)
	sender := mailBlockSender{Kind: "address", Value: "hidden@example.org"}
	set, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, key, 4, []mailBlockSender{sender})
	if err != nil {
		t.Fatal(err)
	}
	readers, err := mailBlockReaders(ctx, writer.sealer, repo, []Id{receiver.id}, world.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := mailBlockSeal(writer.sealer, repo, set, readers)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(sender.Value)) || bytes.Contains(data, key) {
		t.Fatal("secret contains decision or key")
	}
	for _, other := range []*testDeviceSealDevice{audit, writer} {
		if _, err := mailBlockOpen(DefaultMailBlockSettings(), other.sealer, other.id, repo, mailbox, data); !errors.Is(err, ErrDeviceSealNoEntry) {
			t.Fatalf("non-receiver opened set %v", err)
		}
	}
	opened, err := mailBlockOpen(DefaultMailBlockSettings(), receiver.sealer, receiver.id, repo, mailbox, data)
	if err != nil || opened.Version != 4 || !opened.blocksAddress(sender.Value) {
		t.Fatalf("receiver %v", err)
	}
	if _, err := mailBlockOpen(DefaultMailBlockSettings(), receiver.sealer, receiver.id, NewId(), mailbox, data); err == nil {
		t.Fatal("different repo")
	}
	if _, err := mailBlockOpen(DefaultMailBlockSettings(), receiver.sealer, receiver.id, repo, NewId(), data); err == nil {
		t.Fatal("different mailbox")
	}
	receiver.newReaderKey()
	updated, err := mailBlockReaders(ctx, writer.sealer, repo, []Id{receiver.id}, world.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	senders := []mailBlockSender{sender}
	if bytes.Equal(mailBlockDigest(key, senders, readers), mailBlockDigest(key, senders, updated)) {
		t.Fatal("new receiver key did not invalidate the previous publication")
	}
	var envelope mailBlockEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Data[0] ^= 1
	changed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mailBlockOpen(DefaultMailBlockSettings(), receiver.sealer, receiver.id, repo, mailbox, changed); err == nil {
		t.Fatal("modified set")
	}
}

// Constrain the reply to one recipient and the two permitted fields.
func TestMailBlockReplyOneRecipientAndOnlyTwoFields(t *testing.T) {
	raw := "mailto:drop+123@example.org?body=stop+mail%0D%0Aplease&Subject=leave%20list&to=other@example.net&bcc=nobody@example.net&From=other@example.org"
	args, err := mailBlockReply(raw)
	if err != nil || len(args.To) != 1 || args.To[0] != "drop+123@example.org" || args.Subject != "leave list" || args.Text != "stop+mail\r\nplease" || args.From != "" || len(args.Cc)+len(args.Bcc) > 0 {
		t.Fatalf("reply %+v %v", args, err)
	}
	for _, bad := range []string{"mailto:a@example.org,b@example.org", "mailto:a@example.org%2Cb@example.org", "mailto:a@example.org?subject=ok%0ABcc:bad@example.org", "mailto:a@example.org?body=a&body=b", "mailto:?to=other@example.net", "https://example.org"} {
		if _, err := mailBlockReply(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if target := mailBlockReplyTarget("<https://example.org/>, <" + raw + ">"); target != raw {
		t.Fatal("missing mail fallback")
	}
	if target := mailBlockReplyTarget("<" + raw + ">,<" + raw + ">"); target != "" {
		t.Fatal("multiple mailto URIs")
	}
}
