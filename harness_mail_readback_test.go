//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"sync/atomic"
	"testing"
)

// Return the test mailbox for the sender. Delivery continues through the same fake deposit.
type harnessMailCheckParts struct {
	*mailSendTestParts
	mailbox Id
	reader  *harnessMailCheckStore
}

// Override only the sender's mailbox, leaving the authority, config and deposit intact.
func (self *harnessMailCheckParts) store(repo Id) mailStore {
	if repo == self.mailbox {
		return self.reader
	}
	return self.mailSendTestParts.store(repo)
}

// Only the stored message body can differ. The normal flag and index writes remain in effect.
type harnessMailCheckStore struct {
	mailStore
	variant string
	reads   atomic.Int64
}

// Count full-message reads. A changed body has the same size and a different digest.
func (self *harnessMailCheckStore) ReadBlob(ctx context.Context, path string, limit int64) (*Blob, uint64, error) {
	if _, _, ok := ParseMailMessagePath(path); !ok {
		return self.mailStore.ReadBlob(ctx, path, limit)
	}
	self.reads.Add(1)
	switch self.variant {
	case "different":
		return BlobOf(make([]byte, limit)), 1, nil
	case "unavailable":
		return nil, 0, ErrEvsPathAbsent
	}
	return self.mailStore.ReadBlob(ctx, path, limit)
}

// A local draft reaches exactly one recipient once, even if its copy changes or
// the read is unavailable. A person's ordinary send requests no new read.
func TestHarnessAmplifierMailReadback(t *testing.T) {
	for _, test := range []struct {
		variant string
		want    harnessReadback
	}{
		{variant: "verified", want: harnessReadback{verified: 1}},
		{variant: "different", want: harnessReadback{different: 1}},
		{variant: "unavailable", want: harnessReadback{unknown: 1}},
		{variant: ""},
	} {
		world, parts, mailbox := newMailSendTestWorld(t)
		reader := &harnessMailCheckStore{mailStore: parts.store(mailbox), variant: test.variant}
		world.client.stateLock.Lock()
		world.client.partsOverride = &harnessMailCheckParts{mailSendTestParts: parts, mailbox: mailbox, reader: reader}
		world.client.stateLock.Unlock()
		ctx := t.Context()
		call := &HarnessCall{}
		wantedReads := int64(0)
		if test.variant != "" {
			ctx = harnessCallContext(ctx, call)
			wantedReads = 1
		}
		result, err := world.client.Send(ctx, &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Test", Text: "Write once."})
		if err != nil || result == nil || !result.SentCopy || len(result.Delivered()) != 1 || len(parts.snapshot()) != 1 {
			t.Fatalf("%q changed delivery %v", test.variant, err)
		}
		if call.readback != test.want || result.SentCopyCheck() != test.variant || reader.reads.Load() != wantedReads {
			t.Fatalf("%q observed %+v, %q, %d reads", test.variant, call.readback, result.SentCopyCheck(), reader.reads.Load())
		}
	}
}
