//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The secrets check of what is sent to support (support_scan.go).

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The secrets row of DESIGN-COMPUTE §28.6: what a person hid from their history is not told to support either. No
// pattern knows such a value, only their list, so an agent's message with it, in the text, a file or a file's name, is
// refused, and the person is warned of their own.
func TestSupportScanReadsThePersonsList(t *testing.T) {
	world := newTestSupportWorld(t)
	hidden := "blue-harbor-4417"
	list := newTestRedactionList(t, nil, 86)
	if _, err := list.Redact([]byte(hidden)); err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(list, func() bool { return true })
	world.host.scanShared = func(text []byte) ([]RedactMatch, error) { return redactor.Scan(text), nil }

	text := "the sync stops at " + hidden
	encoded := base64.StdEncoding.EncodeToString([]byte("the machine is " + hidden + " here"))
	for _, step := range []struct {
		text   string
		files  []*SupportFile
		file   int
		offset int
	}{
		{text: text, file: -1, offset: strings.Index(text, hidden)},
		{text: "the settings say " + encoded, file: -1, offset: -1},
		{text: "see the log", files: []*SupportFile{{Name: "one.txt", Data: []byte("plain")}, {Name: "two.txt", Data: []byte(text)}},
			file: 1, offset: strings.Index(text, hidden)},
		{text: "see the log", files: []*SupportFile{{Name: hidden + ".txt", Data: []byte("plain")}}, file: 0},
	} {
		args := world.harnessArgs(step.text, testSupportCleanRun("call-1"))
		args.Files = step.files
		_, err := world.send(args)
		var refusal *SupportRefusalError
		if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalSecretInMessage || refusal.FileIndex != step.file || refusal.SecretClass == "" {
			t.Fatalf("an agent's message with what the person hides in %d: %v", step.file, err)
		}
		if 0 <= step.offset && refusal.SecretOffset != step.offset {
			t.Errorf("the refusal points at %d, want %d", refusal.SecretOffset, step.offset)
		}
		if strings.Contains(err.Error(), hidden) {
			t.Error("the refusal names the value")
		}
	}
	person := &SupportSendArgs{Surface: SupportSurfacePerson, Text: text}
	if _, err := world.send(person); SupportRefusalOf(err) != SupportRefusalSecretWarned {
		t.Fatalf("the person's own message: %v", err)
	}
	person.SecretConfirmed = true
	if result, err := world.send(person); err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("the person's confirmed message: %v", err)
	}

	// a list that cannot be asked sends nothing unchecked
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrSidecarStoreLocked }
	if _, err := world.send(world.harnessArgs("the sync stops", testSupportCleanRun("call-2"))); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a message no list read: %v", err)
	}
	// nor does the person's own word let one by that a list would have to be asked about
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrRedactionListUnavailable }
	if _, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: text, SecretConfirmed: true}); !errors.Is(err, ErrRedactionListUnavailable) ||
		!errors.Is(err, ErrSupportUnchecked) {
		t.Fatalf("the person's confirmed message with a list that does not read: %v", err)
	}
	world.host.scanShared = nil
	// nor is one sent, or refused for another reason, where the values this device keeps do not read
	world.host.matcherErr = ErrSidecarStoreLocked
	if _, err := world.send(world.harnessArgs("the sync stops", testSupportCleanRun("call-4"))); !errors.Is(err, ErrSupportUnchecked) || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a message whose values do not read: %v", err)
	}
	world.host.matcherErr = nil
	if result, err := world.send(world.harnessArgs("the sync stops", testSupportCleanRun("call-3"))); err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("a plain message: %v", err)
	}
}

// A message that waits is scanned again as it leaves: one with what its person hid meanwhile is not sent, but by their own
// Resend, one no list can be asked about waits on, whatever its person confirmed, and one they sent knowing of the value
// goes once the list reads.
func TestSupportScanReadsAMessageThatWaited(t *testing.T) {
	world := newTestSupportWorld(t)
	hidden := "blue-harbor-4417"
	inFile := world.harnessArgs("see the log", testSupportCleanRun("call-2"))
	inFile.Surface, inFile.Sender, inFile.Run = SupportSurfacePerson, nil, nil
	inFile.Files = []*SupportFile{{Name: "one.txt", Data: []byte("it stops at " + hidden)}}
	confirmed := &SupportSendArgs{Surface: SupportSurfacePerson, Text: "I mean " + hidden, SecretConfirmed: true}
	refs := []string{}
	for _, args := range []*SupportSendArgs{world.harnessArgs("the sync stops at "+hidden, testSupportCleanRun("call-1")), inFile, confirmed} {
		if args == confirmed {
			// what the person hides by now is what they are told of, and send all the same
			world.hide(hidden)
		}
		sent, err := world.send(args)
		if err != nil || sent.Outcome != SupportOutcomeQueued {
			t.Fatalf("a message before its value was hidden, or confirmed with it: %+v, %v", sent, err)
		}
		refs = append(refs, sent.ClientRef)
	}
	posted := func() []string {
		texts := []string{}
		for _, post := range world.service.snapshot() {
			texts = append(texts, post.body.Text)
		}
		slices.Sort(texts)
		return texts
	}

	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrRedactionListUnavailable }
	world.pass()
	if texts := posted(); len(texts) != 0 {
		t.Fatalf("with no list to ask %q left", texts)
	}
	for _, ref := range refs {
		if message := testSupportOutboxMessage(world.outbox(), ref); message == nil || message.State != "sending" || message.Hold != SupportHoldUnscanned {
			t.Fatalf("with no list to ask the message is %+v", message)
		}
	}

	world.hide(hidden)
	world.clock.advance(world.client.settings.RetryMaxInterval)
	world.pass()
	for _, ref := range refs[:2] {
		if message := testSupportOutboxMessage(world.outbox(), ref); message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret {
			t.Errorf("with its value hidden the message is %+v", message)
		}
	}
	if texts := posted(); !slices.Equal(texts, []string{"I mean " + hidden}) {
		t.Fatalf("with the value hidden %q left", texts)
	}

	if _, err := world.client.Resend(t.Context(), refs[0]); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if texts := posted(); !slices.Equal(texts, []string{"I mean " + hidden, "the sync stops at " + hidden}) {
		t.Fatalf("after the person sent it again %q left", texts)
	}

	// one given up for the network alone told its person of no value, so their Resend is no answer about one
	hide := world.host.scanShared
	world.host.scanShared, world.service.failNext = nil, 1<<20
	unsent, err := world.send(testSupportPersonArgs("later I saw " + hidden))
	if err != nil {
		t.Fatal(err)
	}
	world.passTheWindow()
	if message := testSupportOutboxMessage(world.outbox(), unsent.ClientRef); message == nil || message.State != "not_sent" || message.Hold != "" {
		t.Fatalf("after its window the message is %+v", message)
	}
	world.host.scanShared, world.service.failNext = hide, 0
	for _, sent := range []bool{false, true} {
		if _, err := world.client.Resend(t.Context(), unsent.ClientRef); err != nil {
			t.Fatal(err)
		}
		world.pass()
		message := testSupportOutboxMessage(world.outbox(), unsent.ClientRef)
		if left := slices.Contains(posted(), "later I saw "+hidden); left != sent || !sent && (message == nil || message.Hold != SupportHoldSecret) {
			t.Fatalf("sent again, it left: %t, want %t, and it is %+v", left, sent, message)
		}
	}
}

// Has the person's list hold values and nothing else, as they hide them.
func (self *testSupportWorld) hide(values ...string) {
	self.host.scanShared = func(text []byte) ([]RedactMatch, error) {
		matches := []RedactMatch{}
		for _, value := range values {
			if start := bytes.Index(text, []byte(value)); 0 <= start {
				matches = append(matches, RedactMatch{Rule: "listed", Start: start, End: start + len(value)})
			}
		}
		return matches, nil
	}
}

// What the person sends knowing that it holds a value they hide goes with that value alone: once they hide more of it, in
// its text, a file's name or a file, while it waits, it stays not sent, and their Resend sends it as it is.
func TestSupportScanAsksAgainOnceMoreOfAConfirmedMessageIsHidden(t *testing.T) {
	const known, later = "blue-harbor-4417", "grey-pier-9027"
	for i, args := range []*SupportSendArgs{
		{Text: "I mean " + known + " and " + later},
		{Text: "I mean " + known, Files: []*SupportFile{{Name: later + ".txt", Data: []byte("nothing else")}}},
		{Text: "I mean " + known, Files: []*SupportFile{{Name: "one.txt", Data: []byte("nothing")}, {Name: "two.txt", Data: []byte("it stops at " + later)}}},
	} {
		for _, hidesMore := range []bool{false, true} {
			world := newTestSupportWorld(t)
			world.hide(known)
			args.Surface, args.SecretConfirmed = SupportSurfacePerson, false
			if _, err := world.send(args); SupportRefusalOf(err) != SupportRefusalSecretWarned {
				t.Fatalf("message %d with a hidden value is answered %v", i, err)
			}
			args.SecretConfirmed = true
			world.service.failNext = 1
			sent, err := world.send(args)
			if err != nil || sent.Outcome != SupportOutcomeQueued {
				t.Fatalf("message %d confirmed is answered %+v, %v", i, sent, err)
			}
			world.pass()
			if hidesMore {
				world.hide(known, later)
			}
			world.clock.advance(world.client.settings.RetryMaxInterval)
			world.pass()
			message := testSupportOutboxMessage(world.outbox(), sent.ClientRef)
			if !hidesMore {
				if message != nil || len(world.service.snapshot()) != 1 {
					t.Errorf("message %d, of which nothing more was hidden, is %+v", i, message)
				}
				continue
			}
			if message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret || len(world.service.snapshot()) != 0 {
				t.Fatalf("message %d, of which more was hidden, is %+v after %d posts", i, message, len(world.service.snapshot()))
			}
			if _, err := world.client.Resend(t.Context(), sent.ClientRef); err != nil {
				t.Fatal(err)
			}
			world.pass()
			if posts := world.service.snapshot(); len(posts) != 1 || posts[0].body.Text != args.Text || len(world.service.attachments) != len(args.Files) {
				t.Errorf("message %d sent again came to %d posts and %d files", i, len(posts), len(world.service.attachments))
			}
		}
	}
}

// What the person keeps again of a message they sent knowing what it holds is nothing to ask them about: it goes while every
// byte of it that is hidden was hidden as they decided, however the list finds it now.
func TestSupportScanSendsAConfirmedMessageOnceLessOfItIsHidden(t *testing.T) {
	const first, second = "blue-harbor-4417", "grey-pier-9027"
	for _, c := range []struct {
		name      string
		told, now []string
		maxCount  int
		sent      bool
	}{
		{name: "one of two kept", told: []string{first, second}, now: []string{second}, sent: true},
		{name: "a part of one", told: []string{first}, now: []string{"harbor"}, sent: true},
		{name: "two found as one", told: []string{"blue-harbor", "-4417"}, now: []string{first}, sent: true},
		{name: "one in the other's place", told: []string{first}, now: []string{second}},
		{name: "more around it", told: []string{"harbor"}, now: []string{first}},
		{name: "too many to keep, the same", told: []string{first, second}, now: []string{first, second}, maxCount: 1, sent: true},
		{name: "too many to keep, others", told: []string{first, second}, now: []string{first, "it"}, maxCount: 1},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			for _, inFile := range []bool{false, true} {
				world := newTestSupportWorld(t)
				if 0 < c.maxCount {
					world.client.settings.HiddenSpanMaxCount = c.maxCount
				}
				args := testSupportPersonArgs("I mean " + first + " and " + second + ", and it")
				if inFile {
					args.Files, args.Text = []*SupportFile{{Name: "one.txt", Data: []byte(args.Text)}}, "see the file"
				}
				args.SecretConfirmed = true
				world.hide(c.told...)
				world.service.failNext = 1
				sent, err := world.send(args)
				if err != nil || sent.Outcome != SupportOutcomeQueued {
					t.Fatalf("confirmed it is answered %+v, %v", sent, err)
				}
				world.pass()
				world.hide(c.now...)
				world.clock.advance(world.client.settings.RetryMaxInterval)
				world.pass()
				message := testSupportOutboxMessage(world.outbox(), sent.ClientRef)
				if posts := len(world.service.snapshot()); (posts == 1) != c.sent || (message == nil) != c.sent || message != nil && message.Hold != SupportHoldSecret {
					t.Errorf("in a file %t: it is %+v after %d posts", inFile, message, posts)
				}
			}
		}()
	}
}

// What the person hid on another device while this one was offline holds back a message that waited here: the list takes it
// before the message is scanned, once for all that wait. A message just written asks for nothing.
func TestSupportScanTakesWhatWasHiddenElsewhere(t *testing.T) {
	const hidden = "blue-harbor-4417"
	world := newTestSupportWorld(t)
	world.service.failNext = 2
	refs := []string{}
	for _, text := range []string{"the sync stops at " + hidden, "and it stops again"} {
		sent, err := world.send(testSupportPersonArgs(text))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, sent.ClientRef)
	}
	world.pass()
	if world.host.takeDecisionsCount != 0 {
		t.Fatalf("a message just written asked %d times for what was decided elsewhere", world.host.takeDecisionsCount)
	}
	world.host.takeDecisions = func() { world.hide(hidden) }
	world.clock.advance(world.client.settings.RetryMaxInterval)
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), refs[0]); message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret {
		t.Fatalf("with its value hidden on another device the message is %+v", message)
	}
	if posts := world.service.snapshot(); len(posts) != 1 || posts[0].idempotencyKey != refs[1] || world.host.takeDecisionsCount != 1 {
		t.Fatalf("%d messages left after %d questions", len(posts), world.host.takeDecisionsCount)
	}
}

// Where the decisions did not come, as on a device that is still coming back online, the messages of that pass wait for them
// once, and the next pass asks again, however soon it is: what it sends may hold what was hidden meanwhile.
func TestSupportScanAsksAgainWhereTheDecisionsDidNotCome(t *testing.T) {
	const hidden = "blue-harbor-4417"
	world := newTestSupportWorld(t)
	interval := world.client.settings.RetryFirstInterval
	send := func(text string) string {
		t.Helper()
		sent, err := world.send(testSupportPersonArgs(text))
		if err != nil {
			t.Fatal(err)
		}
		return sent.ClientRef
	}
	world.service.failNext = 3
	send("the sync stops")
	send("and it stops again")
	world.pass()
	world.clock.advance(interval / 2)
	later := send("it stops at " + hidden)
	world.pass()

	world.host.takeDecisionsFails = true
	world.clock.advance(interval / 2)
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 2 || world.host.takeDecisionsCount != 1 {
		t.Fatalf("while no decision comes %d messages left after %d questions", len(posts), world.host.takeDecisionsCount)
	}
	world.host.takeDecisionsFails = false
	world.host.takeDecisions = func() { world.hide(hidden) }
	world.clock.advance(interval / 2)
	world.pass()
	message := testSupportOutboxMessage(world.outbox(), later)
	if message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret || world.host.takeDecisionsCount != 2 {
		t.Fatalf("a message due soon after is %+v after %d questions", message, world.host.takeDecisionsCount)
	}
}

// A device that slept since the list took the decisions takes them again: by the clock of its process, which stood still
// meanwhile, they came a moment ago.
func TestSupportScanTakesTheDecisionsAgainAfterASleep(t *testing.T) {
	const hidden = "blue-harbor-4417"
	world := newTestSupportWorld(t)
	at := time.Now()
	set := func(now time.Time) {
		world.clock.stateLock.Lock()
		defer world.clock.stateLock.Unlock()
		world.clock.now = now
	}
	set(at)
	interval := world.client.settings.RetryFirstInterval
	world.service.failNext = 3
	first, err := world.send(testSupportPersonArgs("the sync stops at " + hidden))
	if err != nil {
		t.Fatal(err)
	}
	world.pass()
	taken := at.Add(interval + time.Second)
	set(taken)
	world.pass()
	if world.host.takeDecisionsCount != 1 || len(world.service.snapshot()) != 0 {
		t.Fatalf("a message that waited asked %d times and left %d times", world.host.takeDecisionsCount, len(world.service.snapshot()))
	}
	world.host.takeDecisions = func() { world.hide(hidden) }
	world.service.failNext = 0
	set(testClockSlept(t, taken, time.Second, 8*time.Hour))
	world.pass()
	message := testSupportOutboxMessage(world.outbox(), first.ClientRef)
	if message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret || world.host.takeDecisionsCount != 2 {
		t.Fatalf("after the sleep the message is %+v after %d questions", message, world.host.takeDecisionsCount)
	}
}

// A message support took, its answer lost, is not shown as not sent once its person hides what it holds: support has its
// words already. The device asks, and until it knows it neither sends the message again nor says that it did not leave.
// What a file of it holds has not left yet, and stays until the person sends it.
func TestSupportScanKnowsAMessageSupportHoldsAlready(t *testing.T) {
	const hidden = "blue-harbor-4417"
	world := newTestSupportWorld(t)
	// the results of the tries that failed, as the support log says them
	results := func() []string {
		results := []string{}
		for _, event := range testSupportLogEvents(testSupportLogBundle(t, world.log, nil).Document, "support.post_failed") {
			results = append(results, fmt.Sprint(event.Fields["post_result"]))
		}
		return results
	}
	lose := func(args *SupportSendArgs) string {
		t.Helper()
		world.host.scanShared = nil
		world.service.loseAnswerNext = 1
		sent, err := world.send(args)
		if err != nil || sent.Outcome != SupportOutcomeQueued {
			t.Fatalf("a message before its value was hidden: %+v, %v", sent, err)
		}
		world.pass()
		world.hide(hidden)
		world.clock.advance(world.client.settings.RetryMaxInterval)
		return sent.ClientRef
	}

	words := lose(testSupportPersonArgs("the sync stops at " + hidden))
	world.service.failLookupNext = 1
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), words); message == nil || message.State != "sending" || message.Hold != "" {
		t.Fatalf("while support cannot say what it holds the message is %+v", message)
	}
	world.clock.advance(world.client.settings.RetryMaxInterval)
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), words); message != nil || len(world.service.snapshot()) != 1 {
		t.Fatalf("a message support holds is %+v after %d posts", message, len(world.service.snapshot()))
	}
	if stubs, err := world.client.List(&SupportListArgs{}); err != nil || len(stubs) != 1 || stubs[0].Status != "received" || stubs[0].Messages != 1 {
		t.Fatalf("the conversation shows %+v, %v", stubs, err)
	}
	if failed := results(); !slices.Equal(failed, []string{"server_error", "server_error"}) {
		t.Fatalf("the support log says of the tries %q", failed)
	}

	inFile := testSupportPersonArgs("see the log")
	inFile.Files = []*SupportFile{{Name: "one.txt", Data: []byte("it stops at " + hidden)}}
	file := lose(inFile)
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), file); message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret ||
		len(world.service.attachments) != 0 {
		t.Fatalf("a message whose file holds the value is %+v after %d files", message, len(world.service.attachments))
	}
	if failed := results(); !slices.Equal(failed, []string{"server_error", "server_error", "server_error", "client_error"}) {
		t.Fatalf("the support log says of the tries %q", failed)
	}
	if _, err := world.client.Resend(t.Context(), file); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), file); message != nil || len(world.service.attachments) != 1 {
		t.Fatalf("sent again by its person it is %+v after %d files", message, len(world.service.attachments))
	}
}

// A file goes as its person sent it, knowing what it holds, where support took the message's words before they hid something
// in those: the words cannot be held back any more, and of the file nothing more is hidden. Once more of the file is, it
// stays.
func TestSupportScanSendsTheConfirmedFileOfAMessageSupportHolds(t *testing.T) {
	const known, later = "blue-harbor-4417", "grey-pier-9027"
	for _, c := range []struct {
		name string
		data string
		sent bool
	}{
		{name: "what they knew of", data: "it stops at " + known, sent: true},
		{name: "more of it hidden", data: "it stops at " + known + " and " + later},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			world := newTestSupportWorld(t)
			world.hide(known)
			args := testSupportPersonArgs("I mean " + later)
			args.Files, args.SecretConfirmed = []*SupportFile{{Name: "one.txt", Data: []byte(c.data)}}, true
			world.service.loseAnswerNext = 1
			sent, err := world.send(args)
			if err != nil || sent.Outcome != SupportOutcomeQueued {
				t.Fatalf("confirmed it is answered %+v, %v", sent, err)
			}
			world.pass()
			world.hide(known, later)
			world.clock.advance(world.client.settings.RetryMaxInterval)
			world.pass()
			message := testSupportOutboxMessage(world.outbox(), sent.ClientRef)
			if files := len(world.service.attachments); (message == nil) != c.sent || (files == 1) != c.sent || message != nil && message.Hold != SupportHoldSecret {
				t.Fatalf("it is %+v after %d files", message, files)
			}
			if posts := len(world.service.snapshot()); posts != 1 {
				t.Errorf("its words left %d times", posts)
			}
		}()
	}
}

// Support's limit on what a device asks says nothing of a message that may have reached it: the message is not shown as not
// sent for it, and waits until support answers. Under a refusal that no wait mends it is not sent.
func TestSupportScanAsksAgainWhereSupportAnswersNoMoreQuestions(t *testing.T) {
	const hidden = "blue-harbor-4417"
	for _, c := range []struct {
		name   string
		status int
		state  string
		hold   SupportHold
	}{
		{name: "over the limit", status: http.StatusTooManyRequests, state: "sending"},
		{name: "refused", status: http.StatusBadRequest, state: "not_sent", hold: SupportHoldSecret},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			world := newTestSupportWorld(t)
			world.service.loseAnswerNext = 1
			sent, err := world.send(testSupportPersonArgs("the sync stops at " + hidden))
			if err != nil {
				t.Fatal(err)
			}
			world.pass()
			world.hide(hidden)
			world.service.refuseLookup = c.status
			world.clock.advance(world.client.settings.RetryMaxInterval)
			world.pass()
			if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != c.state || message.Hold != c.hold {
				t.Fatalf("while support does not say what it holds the message is %+v", message)
			}
			if c.state != "sending" {
				return
			}
			world.service.refuseLookup = 0
			world.clock.advance(world.client.settings.RetryMaxInterval)
			world.pass()
			if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message != nil || len(world.service.snapshot()) != 1 {
				t.Fatalf("a message support holds is %+v after %d posts", message, len(world.service.snapshot()))
			}
		}()
	}
}

// A message given up, which its person sends again, is asked about as one that was tried: their Resend counts the tries
// from none, and where no vault took its entry nothing else says that it may have reached support.
func TestSupportScanAsksAboutAMessageSentAgain(t *testing.T) {
	const hidden = "blue-harbor-4417"
	world := newTestSupportWorld(t)
	world.host.noRecords = true
	world.service.loseAnswerNext = 1
	sent, err := world.send(testSupportPersonArgs("the sync stops at " + hidden))
	if err != nil {
		t.Fatal(err)
	}
	world.pass()
	world.service.failNext = 1 << 20
	world.passTheWindow()
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message == nil || message.State != "not_sent" {
		t.Fatalf("after its window the message is %+v", message)
	}
	world.hide(hidden)
	if _, err := world.client.Resend(t.Context(), sent.ClientRef); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if message := testSupportOutboxMessage(world.outbox(), sent.ClientRef); message != nil || len(world.service.snapshot()) != 1 {
		t.Fatalf("a message support holds is %+v after %d posts", message, len(world.service.snapshot()))
	}
}

// A person's enumerated report holds nobody's words, so it goes from a device whose list does not read, which may be what it
// reports.
func TestSupportReportGoesWithNoListToAsk(t *testing.T) {
	world := newTestSupportWorld(t)
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrRedactionListUnavailable }
	world.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
	if _, err := world.client.Report(t.Context(), &SupportReportArgs{Surface: SupportSurfacePerson, Code: "support.token_failed"}); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if codes := world.postedCodes(); !slices.Equal(codes, []string{"support.token_failed"}) {
		t.Fatalf("with no list to ask the codes %q left, and the outbox holds %+v", codes, world.outbox())
	}
}

// A sign-in code or link refuses an agent's message (§28.6, §28.13), and the numbers and links a report about a program
// is full of do not.
func TestSupportScanFindsSignInCodesAndLinks(t *testing.T) {
	settings := DefaultSupportSettings()
	for text, want := range map[string]string{
		"it says Your code is 493021 and stops":                                            "493021",
		"the login code: 493 021 never works":                                              "493 021",
		"the page took 493021 as my passcode twice":                                        "493021",
		"your one-time password (OTP) is 493021":                                           "493021",
		"your login code for Example is 493021":                                            "493021",
		"your verification code\n\n493021\n":                                               "493021",
		"it prints {\"verification_code\": \"493021\"}":                                    "493021",
		"it logs {\\\"otpCode\\\":\\\"493021\\\"}":                                         "493021",
		"it was run with MFA_CODE=493021 set":                                              "493021",
		"your OTP code is 493021":                                                          "493021",
		"open https://app.example/login?next=%2Freset%3Ftoken%3D8f3kd02mfa9sk1":            "https://app.example/login",
		"the loop ends at 48211 where my code calls it":                                    "",
		"my code 48211 lines long is slow":                                                 "",
		"my code: line 48211 fails":                                                        "",
		"my code port 48211 is taken":                                                      "",
		"see https://git.example/org/auth/commit/8f3cd02ba9e1c4d58f3cd02ba9e1c4d58f3cd02b": "",
		"see https://git.example/org/auth/actions/runs/123456789012":                       "",
		"it opens https://app.example/oauth/authorize?client_id=8f3kd02mfa9sk1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb":     "",
		"it answers https://app.example/oauth/callback?error=access_denied&error_description=Request+1234567+was+denied+by+you": "",
		"see https://git.example/org/repo/blob/main/auth/session.go#L10482-L10490":                                              "",
		"see https://git.example/org/repo/blob/main/auth/session.go#L1482-L1490":                                                "",
		"see https://git.example/org/auth/issues/12#issuecomment-1234567890":                                                    "",
		"see https://docs.example/oauth/client-credentials-v2#2-create-token":                                                   "",
		"see https://docs.example/auth/login?v=1.24.3#troubleshootingGuide":                                                     "",
		"it opens https://app.example/#/reset/8f3kd02mfa9sk1":                                                                   "https://app.example/#/reset",
		"it opens https://app.example/magic#8f3kd02mfa9sk1":                                                                     "https://app.example/magic",
		"it opens https://app.example/verify/3f2a1b4c-9d1e-4c3b-8a7f-0123456789ab":                                              "https://app.example/verify",
		"Ihr Bestätigungscode ist 493021":                                                                                       "493021",
		"votre code de vérification est 493021":                                                                                 "493021",
		"tu código de verificación es 493021":                                                                                   "493021",
		"493021 è il tuo codice di verifica":                                                                                    "493021",
		"您的验证码是493021，请勿泄露":                                                                                                     "493021",
		"验证码：493021":                                                                "493021",
		"確認コードは493021です":                                                            "493021",
		"第48211行的验证码组件":                                                             "",
		"493021 is your verification code, it said":                                 "493021",
		"your one-time password is \"K7Q2M9\" they wrote":                           "K7Q2M9",
		"Ihr Bestätigungscode: 493021":                                              "493021",
		"open https://app.example/signin?token=8f3kd02mfa9sk1 on the phone":         "https://app.example/signin",
		"it opens https://app.example/reset-password/8f3kd02mfa9sk1.":               "https://app.example/reset-password",
		"the build ends with error code 4041":                                       "",
		"exit code 137137, then status code: 5031":                                  "",
		"the login code fails since version 20481":                                  "",
		"your code is broken on line 4821":                                          "",
		"see https://git.example/org/repo/blob/main/auth/session.go":                "",
		"see https://git.example/org/repo/blob/main/auth/oauth2_client_exchange.go": "",
		"see https://git.example/org/auth/issues/123456":                            "",
		"the page https://app.example/login?lang=en is blank":                       "",
		"the page https://app.example/docs/8f3kd02mfa9sk1 is blank":                 "",
		"verification code entry at 10:4530 fails with request 493021 in the log":   "",
		"port 49302 is taken, and " + strings.Repeat("the login code path, ", 4096): "",
	} {
		match := supportSignIn([]byte(text), settings)
		switch {
		case want == "" && match != nil:
			t.Errorf("a %s in %.80q", match.Class, text)
		case want != "" && (match == nil || !strings.HasPrefix(text[match.Offset:], want)):
			t.Errorf("none found where it stands in %.80q: %+v", text, match)
		}
	}
	world := newTestSupportWorld(t)
	_, err := world.send(world.harnessArgs("it says your code is 493021", testSupportCleanRun("call-1")))
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalSecretInMessage || refusal.SecretClass != supportSecretSignInCode {
		t.Fatalf("an agent's sign-in code: %v", err)
	}
	if result, err := world.send(world.harnessArgs("the build ends with error code 4041", testSupportCleanRun("call-2"))); err != nil ||
		result.Outcome != SupportOutcomeQueued {
		t.Fatalf("an error code: %v", err)
	}
}
