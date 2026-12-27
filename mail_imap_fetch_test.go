//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// What a stranger's message can make BODYSTRUCTURE meet (mail_imap_fetch.go's structure row): MIME that holds no part,
// entities nested as deep and parts as many as fit in a message. A mail app that asks for the folder gets an answer for
// each, and its connection stands.

package sidecar

import (
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
)

// The levels of structure, following the last child of each multipart and each enclosed message, and the innermost.
func testMailImapStructureDepth(structure imap.BodyStructure) (int, *imap.BodyStructureSinglePart) {
	depth := 0
	for {
		switch entity := structure.(type) {
		case *imap.BodyStructureMultiPart:
			structure = entity.Children[len(entity.Children)-1]
		case *imap.BodyStructureSinglePart:
			if entity.MessageRFC822 == nil {
				return depth, entity
			}
			structure = entity.MessageRFC822.BodyStructure
		}
		depth += 1
	}
}

// A multipart with no part that parses is answered with an empty text part, and the app's connection stands: spam and
// messages cut on their way hold such ones, and an app whose connection ends at one never gets past it.
func TestMailImapStructureOfAMultipartWithNoPart(t *testing.T) {
	bodies := []string{
		// no boundary, one that does not parse, a body with no boundary line, nothing after the header, only the end line
		"Content-Type: multipart/mixed\r\n\r\ntext\r\n",
		"Content-Type: multipart/mixed; boundary=\"a\r\n\r\n--a\r\n\r\ntext\r\n--a--\r\n",
		"Content-Type: multipart/alternative; boundary=a\r\n\r\ntext\r\n",
		"Content-Type: multipart/mixed; boundary=a\r\n\r\n",
		"Content-Type: multipart/mixed; boundary=a\r\n\r\n--a--\r\n",
		// one within another
		"Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: multipart/related; boundary=b\r\n\r\n--a--\r\n",
	}
	world := newTestMailImapWorld(t, nil)
	mailbox := world.networks[0].mailbox
	for index, body := range bodies {
		number, timeMillis := uint64(3+index), testMailImapBaseMillis+uint64(3+index)*1000
		testMailImapDeliver(t, mailbox, number, timeMillis)
		mailbox.put(MailMessagePath(MailYearMonthOf(timeMillis), testMailId(number)), []byte("Subject: broken\r\nMIME-Version: 1.0\r\n"+body))
	}
	client := world.signedIn(nil)
	messages, err := client.Fetch(imap.SeqSet{{Start: 1, Stop: 0}}, &imap.FetchOptions{
		UID: true, Envelope: true, BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect()
	if err != nil || len(messages) != 2+len(bodies) {
		t.Fatalf("a folder with broken messages: %d of %d, %v", len(messages), 2+len(bodies), err)
	}
	for index, message := range messages[2:] {
		_, part := testMailImapStructureDepth(message.BodyStructure)
		if _, ok := message.BodyStructure.(*imap.BodyStructureMultiPart); !ok || part.Type != "text" || part.Subtype != "plain" || part.Size != 0 {
			t.Errorf("message %d: %T, its part %+v", index, message.BodyStructure, part)
		}
	}
	if err := client.Noop().Wait(); err != nil {
		t.Fatalf("the connection after them: %v", err)
	}
}

// The walk ends at its bounds however deep a message nests and however many parts it holds: what lies past the depth is
// told as a file, parts past the count are left out, and a part whose header has no end ends the walk.
func TestMailImapStructureIsBounded(t *testing.T) {
	settings := DefaultMailImapServerSettings()
	// deep enough that a walk with no bound shows, and no stack is at risk in this test
	levels := 10 * settings.StructureMaxDepth
	for name, message := range map[string]string{
		"enclosed messages": strings.Repeat("Content-Type: message/rfc822\r\n\r\n", levels),
		"multiparts": func() string {
			text := &strings.Builder{}
			for level := range levels {
				fmt.Fprintf(text, "Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n", level, level)
			}
			return text.String()
		}(),
	} {
		depth, innermost := testMailImapStructureDepth(mailImapBodyStructure(strings.NewReader(message+"\r\ntext\r\n"), settings))
		if depth != settings.StructureMaxDepth || innermost.Type != "application" || innermost.Subtype != "octet-stream" || innermost.Size == 0 {
			t.Errorf("%s: %d levels, the innermost %+v", name, depth, innermost)
		}
	}

	settings.StructurePartMaxCount = 50
	parts := "Content-Type: multipart/mixed; boundary=a\r\n\r\n" + strings.Repeat("--a\r\n\r\none\r\n", 200) + "--a--\r\n"
	structure, ok := mailImapBodyStructure(strings.NewReader(parts), settings).(*imap.BodyStructureMultiPart)
	if !ok || len(structure.Children) != settings.StructurePartMaxCount {
		t.Fatalf("200 parts: %+v", structure)
	}

	// the parts before one whose header has no end are told, and a long part does not count against the next's header
	long := strings.Repeat("a line of text\r\n", mailHeaderMaxByteCount/8)
	endless := "Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\n\r\n" + long + "\r\n--a\r\nContent-Type: text/html\r\n\r\ntwo\r\n--a\r\n" +
		strings.Repeat("X-Line: x\r\n", mailHeaderMaxByteCount/4) + "\r\nthree\r\n--a--\r\n"
	structure, ok = mailImapBodyStructure(strings.NewReader(endless), settings).(*imap.BodyStructureMultiPart)
	if !ok || len(structure.Children) != 2 {
		t.Fatalf("a part's endless header: %+v", structure)
	}
	if first, ok := structure.Children[0].(*imap.BodyStructureSinglePart); !ok || int(first.Size) != len(long) {
		t.Fatalf("the part before it: %+v", structure.Children[0])
	}
	section := &strings.Builder{}
	if err := mailImapWriteSection(section, strings.NewReader(endless), &imap.FetchItemBodySection{Part: []int{2}}); err != nil || section.String() != "two" {
		t.Fatalf("the second part: %q, %v", section, err)
	}
}
