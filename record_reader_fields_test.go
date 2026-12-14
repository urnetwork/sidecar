//go:build !js

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// Only a rewrite needs the exact non-slot fields, including the unknown ones. An ordinary read
// still owns each field it uses once the input buffer goes away.
func TestRecordReaderOmitsRewriteBytes(t *testing.T) {
	inputs := testRecordSealedFixture()
	env := testRecordSealEnv(t, inputs.writer, ed25519.NewKeyFromSeed(inputs.seed), inputs.randoms[0])
	sealed, err := RecordSeal(env, inputs.argses[0])
	if err != nil {
		t.Fatal(err)
	}
	unknown := protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), []byte("extra"))
	entry := append(sealed.EntryBytes(&inputs.slotId, 7), unknown...)
	want := append(sealed.EntryBytes(nil, 0), unknown...)
	rewrite := &recordEntryFields{}
	if err := rewrite.parse(entry); err != nil {
		t.Fatal(err)
	}
	read := &recordEntryFields{}
	if err := read.parseFields(entry, false); err != nil {
		t.Fatal(err)
	}
	clear(entry)
	if !bytes.Equal(rewrite.kept, want) || read.kept != nil {
		t.Fatalf("rewrite kept %d bytes, want %d, reader kept %d", len(rewrite.kept), len(want), len(read.kept))
	}
	if !bytes.Equal(read.signed, sealed.Signed) || !bytes.Equal(read.sealedBody, sealed.SealedBody) ||
		!bytes.Equal(read.keySlotId, inputs.slotId[:]) || read.keyIndex != 7 || read.version != recordEntryVersion || read.bodyApart {
		t.Fatal("the reader lost an entry field")
	}
}
