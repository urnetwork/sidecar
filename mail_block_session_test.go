//go:build !sidecar_http && !js && !ios_extension

// Apply recipient block rules at the SMTP boundary without affecting unrelated deliveries.
package sidecar

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// Assemble the local SMTP session and the receiving device's block state.
func testMailBlockWorld(t *testing.T) *mailSessionTestWorld {
	t.Helper()
	cache := &mailBlockCache{}
	world := newMailSessionTestWorld(t, func(args *MailSessionArgs) {
		args.blocks = cache.active
	})
	mailbox := world.recipients[testMailSessionAlice].RepoId
	set, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, bytes.Repeat([]byte{0x61}, mailBlockKeySize), 1, []mailBlockSender{
		{Kind: "address", Value: "blocked@example.org"}, {Kind: "list", Value: "newsletter.example"}, {Kind: "domain", Value: "sender.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.install(set); err != nil {
		t.Fatal(err)
	}
	return world
}

// Keep recipient decisions independent and handle a null reverse path.
func TestMailBlockRcptIsolationAndNullReversePath(t *testing.T) {
	world := testMailBlockWorld(t)
	sender := world.open(testMailSessionIngress(t))
	sender.expect("EHLO mail.sender.example", 250)
	sender.expect("MAIL FROM:<blocked@EXAMPLE.ORG>", 250)
	if reply := sender.expect("RCPT TO:<"+testMailSessionAlice+">", 550); reply != "5.7.1 Delivery not authorized, message refused" {
		t.Fatalf("refusal disclosed the reason %s", reply)
	}
	sender.expect("RCPT TO:<"+testMailSessionBob+">", 250)
	codes, _ := sender.data(testMailSessionMessage("bob"))
	if code := <-codes; code != 250 {
		t.Fatalf("other mailbox %d", code)
	}
	sender.expect("MAIL FROM:<>", 250)
	sender.expect("RCPT TO:<"+testMailSessionAlice+">", 250)
	codes, _ = sender.data([]byte("From: blocked@example.org\r\n\r\nNotice\r\n"))
	if code := <-codes; code != 250 {
		t.Fatalf("delivery notice %d", code)
	}
	if len(world.takenDeposits()) != 2 {
		t.Fatal("wrong number of deposits")
	}
}

// Refuse blocked mail before the final byte can commit a delivery.
func TestMailBlockRefusesBeforeTheLastByteCommits(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		bdat         bool
	}{
		{name: "list", header: "List-Id: Weekly <NewsLetter.example>\r\nFrom: editor@other.example", bdat: false},
		{name: "chunked", header: "List-Id: Weekly <newsletter.example>\r\nFrom: editor@other.example", bdat: true},
		{name: "from", header: "From: other@example.org, Blocked <blocked@example.org>", bdat: false},
		{name: "domain", header: "From: member@a.b.sender.invalid", bdat: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			world := testMailBlockWorld(t)
			sender := world.open(testMailSessionIngress(t))
			sender.envelope(testMailSessionAlice)
			if reply := sender.expect("RCPT TO:<"+testMailSessionBob+">", 452); !strings.HasPrefix(reply, "4.5.3") {
				t.Fatalf("split %s", reply)
			}
			message := []byte(tc.header + "\r\nSubject: updates\r\n\r\nbody\r\n")
			var code int
			var reply string
			if tc.bdat {
				if _, err := fmt.Fprintf(sender.conn, "BDAT %d LAST\r\n%s", len(message), message); err != nil {
					t.Fatal(err)
				}
				code, reply = sender.reply()
			} else {
				codes, replies := sender.data(message)
				code, reply = <-codes, <-replies
			}
			if code != 550 || reply != "5.7.1 Delivery not authorized, message refused" || len(world.takenDeposits()) != 0 {
				t.Fatalf("refusal %d %s, deposits %d", code, reply, len(world.takenDeposits()))
			}
		})
	}
}
