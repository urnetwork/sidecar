//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// Owner decision 815's working set on the daemon's local mail servers (R-EVS-14; mail_send_stream_memory_test.go's
// form): IMAP FETCH's answers made from a 40 MiB message in a blob, and SMTP DATA's 40 MiB taken into a blob and
// submitted from it, each growing the heap by less than 4 MiB, sampled exactly in a stopped-world child. The servers
// are the desktop's alone, so these tests build on its legs.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"runtime"
	"testing"

	"github.com/emersion/go-imap/v2"
	gomessagetextproto "github.com/emersion/go-message/textproto"
)

// A 40 MiB multipart message, its second part base64 lines, made at any offset as it is read.
func testMailServerStreamMessage() BlobSource {
	head := []byte("From: Ada <ada@sender.example>\r\nTo: bo@acme.root.example\r\nSubject: Large\r\nMessage-ID: <large@sender.example>\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XYZ\"\r\n\r\npreamble\r\n--XYZ\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\nSee the attachment.\r\n--XYZ\r\n" +
		"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=large.bin\r\n\r\n")
	line := []byte("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0\r\n")
	body := &testMailSendRepeated{line: line, count: testMailStreamByteCount / int64(len(line))}
	return BlobConcat(bytes.NewReader(head), body, bytes.NewReader([]byte("--XYZ--\r\n")))
}

// Item 11's IMAP FETCH: a 40 MiB message read into a blob gives its envelope, its body structure, which counts the
// 40 MiB part as it passes, the part's section and the whole message, each read from the blob at offsets: the
// structure counts the part's bytes, the sections hash as the message does, and the heap grows by less than the
// working set.
func TestMailImapFetchWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	message := testMailServerStreamMessage()
	reader := NewBlobReader(message)
	raw, err := CopyToBlob(testMailStreamSealedStore(t), NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), reader, -1)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	part := &imap.FetchItemBodySection{Part: []int{2}}
	var envelopeOk bool
	var structure imap.BodyStructure
	partHash, wholeHash := sha256.New(), sha256.New()
	var sectionErr error
	growth := evsHeapGrowthWhile(t, func() {
		_, envelopeOk = mailImapEnvelope(raw)
		structure = mailImapBodyStructure(raw, DefaultMailImapServerSettings())
		if sectionErr = mailImapWriteSection(partHash, raw, part); sectionErr != nil {
			return
		}
		header, _, headerReader, bodyAt, err := mailImapReadHeader(raw)
		if headerReader != nil {
			headerReader.Close()
		}
		if err != nil {
			sectionErr = err
			return
		}
		written := &bytes.Buffer{}
		if sectionErr = gomessagetextproto.WriteHeader(written, header); sectionErr != nil {
			return
		}
		whole := NewBlobReader(BlobConcat(bytes.NewReader(written.Bytes()), mailSourceFrom(raw, bodyAt)))
		_, sectionErr = io.Copy(wholeHash, whole)
		whole.Close()
	})
	runtime.KeepAlive(raw)
	t.Logf("a FETCH's answers from a %d MiB message grew the heap by %d bytes", message.Size()>>20, growth)
	if !envelopeOk || sectionErr != nil {
		t.Fatalf("the envelope %t: %v", envelopeOk, sectionErr)
	}
	multipart, ok := structure.(*imap.BodyStructureMultiPart)
	if !ok || len(multipart.Children) != 2 {
		t.Fatalf("the structure %#v", structure)
	}
	if attachment, ok := multipart.Children[1].(*imap.BodyStructureSinglePart); !ok || attachment.Size < testMailStreamByteCount-1024 {
		t.Fatalf("the attachment's structure %#v", multipart.Children[1])
	}
	if want := testMailStreamSha256(t, message); [sha256.Size]byte(wholeHash.Sum(nil)) != want {
		t.Error("BODY[] is not the message")
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("a FETCH of a %d byte message grew the heap by %d bytes", message.Size(), growth)
	}
}

// A submitter that takes DATA into a blob on its sealed store and keeps the SHA-256 of what it is asked to send, read
// at offsets, in place of its bytes.
type testMailServerSubmitter struct {
	sealed SidecarStore
	sum    *testMailStreamSum
}

func (self *testMailServerSubmitter) CheckSubmitRecipient(ctx context.Context, recipient string) error {
	return nil
}

func (self *testMailServerSubmitter) submissionBlob(reader io.Reader) (*Blob, error) {
	return CopyToBlob(self.sealed, NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), reader, -1)
}

func (self *testMailServerSubmitter) SubmitMessage(ctx context.Context, args *MailSubmitArgs) (*MailSendResult, error) {
	sum, err := testMailStreamSumOf(args.Source)
	if err != nil {
		return nil, err
	}
	self.sum = sum
	result := &MailSendResult{}
	for _, recipient := range args.Recipients {
		result.Recipients = append(result.Recipients, &MailSendRecipient{Address: recipient, Outcome: MailSendQueued})
	}
	return result, nil
}

// Item 11's SMTP DATA: a session's 40 MiB DATA goes into the submitter's blob and is submitted from it: the
// submission is the message, and the heap grows by less than the working set.
func TestMailSubmissionDataWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	submitter := &testMailServerSubmitter{sealed: testMailStreamSealedStore(t)}
	account := &MailSubmissionAccount{Submitter: submitter}
	server, err := NewMailSubmissionServer(ctx, &MailSubmissionServerArgs{Accounts: func() []*MailSubmissionAccount { return []*MailSubmissionAccount{account} }})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	credential, err := NewMailLocalCredential(&testMailSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewMailLocalCredentialSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := credential.Install(secret.Verifier); err != nil {
		t.Fatal(err)
	}
	session := &mailSubmissionSession{
		server: server, account: account, signIn: &MailLocalSignIn{credential: credential, verifier: secret.Verifier},
		mailTaken: true, recipients: []string{"someone@outside.example"},
	}
	message := newTestMailStreamMessage(testMailStreamByteCount)

	var dataErr error
	growth := evsHeapGrowthWhile(t, func() {
		dataErr = session.Data(io.NewSectionReader(message, 0, message.Size()))
	})
	runtime.KeepAlive(session)
	t.Logf("DATA of a %d MiB message grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if dataErr != nil || submitter.sum == nil || submitter.sum.sha256 != testMailStreamSha256(t, message) {
		t.Fatalf("the submission: %v", dataErr)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("DATA of a %d byte message grew the heap by %d bytes", message.Size(), growth)
	}
}
