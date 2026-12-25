//go:build !ios_extension && !sidecar_http && !js

// Check receiver access to block secrets and limit the fields released in a reply.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// A store that says it takes no format 2 is told apart from one this device has not heard from.
func TestMailBlockStoreTakes(t *testing.T) {
	for _, test := range []struct {
		admitted, known bool
		maxFormat       int
		want            error
	}{
		{admitted: true, known: true, maxFormat: 2},
		{known: true, maxFormat: 2, want: ErrMailBlockFormat},
		{maxFormat: 2, want: ErrMailUnbound},
		{admitted: true, known: true, maxFormat: 1, want: ErrMailUnbound},
	} {
		settings := DefaultEvsSettings()
		settings.MaxFormat = test.maxFormat
		evs := &EvsClient{settings: settings, format2Source: func() (bool, bool) { return test.admitted, test.known }}
		if err := mailBlockStoreTakes(evs); !errors.Is(err, test.want) {
			t.Errorf("a store that answers %t, %t to format %d: %v, not %v", test.admitted, test.known, test.maxFormat, err, test.want)
		} else if errors.Is(err, ErrEvsFormat2GateUnknown) == test.known {
			t.Errorf("a store that answers %t, %t to format %d: %v, which says that an answer is on its way: %t", test.admitted, test.known, test.maxFormat, err, test.known)
		}
	}
	if err := mailBlockStoreTakes(nil); !errors.Is(err, ErrMailUnbound) {
		t.Errorf("no store: %v", err)
	}
}

// Core's answer may come while the store is asked. The choice then goes out or waits a little more, and comes back to the
// person as refused only where the network's store does not take it.
func TestMailBlockStoreTakesAnAnswerThatComesMeanwhile(t *testing.T) {
	for _, admitted := range []bool{true, false} {
		for heardAt := 1; heardAt <= 4; heardAt += 1 {
			lookCount := 0
			evs := &EvsClient{settings: DefaultEvsSettings(), format2Source: func() (bool, bool) {
				lookCount += 1
				return admitted && heardAt <= lookCount, heardAt <= lookCount
			}}
			err := mailBlockStoreTakes(evs)
			switch {
			case errors.Is(err, ErrEvsFormat2GateUnknown) && 1 < heardAt:
			case err == nil && admitted:
			case errors.Is(err, ErrMailBlockFormat) && !admitted:
			default:
				t.Errorf("a store heard at the %d. look to take blocks, %t: %v", heardAt, admitted, err)
			}
		}
	}
	if err := mailBlockStoreTakes(&EvsClient{settings: DefaultEvsSettings()}); !errors.Is(err, ErrMailUnbound) || errors.Is(err, ErrEvsFormat2GateUnknown) {
		t.Errorf("a client with nobody to ask: %v", err)
	}
}

// A receiver that was away for longer than its ReaderKey lasts, or has served none, is left out of the set the others
// get, and is in it again under its new key.
func TestMailBlockReadersLeaveOutAnAbsentReceiver(t *testing.T) {
	ctx := t.Context()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	writer := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	away, here, fresh := world.device(nil), world.device(nil), world.device(nil)
	repo := world.newRepo(member)
	for _, key := range fresh.keys {
		key.uploaded = false
	}
	world.clock.Advance(GkmReaderKeyLifetime)
	here.newReaderKey()
	read := func(receivers ...*testDeviceSealDevice) []Id {
		t.Helper()
		ids := []Id{}
		for _, receiver := range receivers {
			ids = append(ids, receiver.id)
		}
		readers, err := mailBlockReaders(ctx, writer.sealer, repo, ids, world.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		found := []Id{}
		for _, reader := range readers {
			found = append(found, reader.device)
		}
		return found
	}
	if found := read(away, here, fresh); !slices.Equal(found, []Id{here.id}) {
		t.Fatalf("the set goes to %v, not to %s alone", found, here.id)
	}
	if found := read(away); len(found) != 0 {
		t.Fatalf("a lapsed ReaderKey still takes a set: %v", found)
	}
	away.newReaderKey()
	if found := read(away, here); !slices.Equal(found, []Id{away.id, here.id}) {
		t.Fatalf("once it is back the set goes to %v", found)
	}
}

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
	data, err := mailBlockSeal(writer.sealer, repo, set, readers, nil)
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

// Dana's phone and laptop both bring the receivers' set to her decisions. Whichever wrote it, the other sees from the set
// alone that it holds what it would write, so it writes none, however late the first one's receipt comes. Anything that
// makes another set does not pass for this one, and a receiver, which holds the block key and the padded tags, cannot
// use the mark to try which of them are real.
func TestMailBlockSetSaysToItsOwnersDevicesWhatItHolds(t *testing.T) {
	ctx := context.Background()
	world := newTestDeviceSealWorld(t)
	member, mailbox := NewId(), NewId()
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	receiver := world.device(nil)
	repo := world.newRepo(member)
	key, markKey := bytes.Repeat([]byte{42}, mailBlockKeySize), bytes.Repeat([]byte{7}, mailBlockKeySize)
	sam, shop := mailBlockSender{Kind: "address", Value: "sam@reader.example"}, mailBlockSender{Kind: "list", Value: "news.shop.example"}
	// what a device makes the set of
	digestAt := func(device *testDeviceSealDevice, key []byte, senders ...mailBlockSender) ([]byte, []mailBlockReader) {
		readers, err := mailBlockReaders(ctx, device.sealer, repo, []Id{receiver.id}, world.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		return mailBlockDigest(key, senders, readers), readers
	}
	digest, readers := digestAt(phone, key, sam, shop)
	set, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, key, 1, []mailBlockSender{sam, shop})
	if err != nil {
		t.Fatal(err)
	}
	content, err := mailBlockSeal(phone.sealer, repo, set, readers, mailBlockMark(markKey, digest))
	if err != nil {
		t.Fatal(err)
	}
	if same, _ := digestAt(laptop, key, shop, sam); !mailBlockStands(content, markKey, same) {
		t.Fatal("the laptop does not know the phone's set of the same two blocks, and would write it again")
	}
	fewer, _ := digestAt(laptop, key, sam)
	rotated, _ := digestAt(laptop, bytes.Repeat([]byte{43}, mailBlockKeySize), sam, shop)
	receiver.newReaderKey()
	resealed, _ := digestAt(laptop, key, sam, shop)
	unmarked, err := mailBlockSeal(phone.sealer, repo, set, readers, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []struct {
		what    string
		content []byte
		markKey []byte
		digest  []byte
	}{
		{what: "a block taken back", content: content, markKey: markKey, digest: fewer},
		{what: "a new block key", content: content, markKey: markKey, digest: rotated},
		{what: "a receiver's new key", content: content, markKey: markKey, digest: resealed},
		{what: "a receiver that tries the block key as the mark's", content: content, markKey: key, digest: digest},
		{what: "a device with no mark key yet", content: content, markKey: nil, digest: digest},
		{what: "a set with no mark", content: unmarked, markKey: markKey, digest: digest},
		{what: "a file that is no set", content: []byte("{"), markKey: markKey, digest: digest},
	} {
		if mailBlockStands(other.content, other.markKey, other.digest) {
			t.Errorf("%s passed for the set that stands", other.what)
		}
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
