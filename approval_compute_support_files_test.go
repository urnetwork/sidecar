//go:build !ios_extension && !sidecar_http && !js

// Kind 27's files on an approver's device (approval_compute_support_files.go): the device whose outbox holds them shows
// each whole and takes an approval that names every one; each other device says why it takes none; and no file that
// differs from what the action signed is approved or sent.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An outbox holding one message's files.
type testApprovalFiles struct {
	files [][]byte
}

// The message's file at index.
func (self *testApprovalFiles) ApprovalSupportFile(ctx context.Context, clientRef []byte, index int, file *protocol.FileFields) ([]byte, error) {
	if len(self.files) <= index {
		return nil, errors.New("no such file")
	}
	return self.files[index], nil
}

var testApprovalPng = append([]byte("\x89PNG\r\n\x1a\n"), 0, 0, 0, 13)

// A message naming files, as its action signs them.
func testSupportFilesAction(t *testing.T, files *testApprovalFiles) *StoredCanonicalAction {
	t.Helper()
	fields := []*protocol.FileFields{}
	for i, data := range files.files {
		sum := sha256.Sum256(data)
		field := &protocol.FileFields{Name: "build.log", Type: supportFileTypeText, Size: uint64(len(data)), Sha256: sum[:]}
		if bytes.HasPrefix(data, supportPngSignature) {
			field.Name, field.Type = "screen.png", supportFileTypePng
		}
		if i == 1 {
			field.Name = "second‮.txt"
		}
		fields = append(fields, field)
	}
	action, err := NewSupportSendAction(&SupportSendActionArgs{Body: []byte("{}"), CountsTainted: true, Support: &protocol.SupportFields{
		Product: SupportProductUrnetwork, Text: "the build log is attached", ClientRef: bytes.Repeat([]byte{5}, supportClientRefByteCount), Files: fields,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// The SHA-256 of each file as its card shows it, in hex.
func testFilesShown(files *testApprovalFiles) []string {
	shown := []string{}
	for _, data := range files.files {
		sum := sha256.Sum256(data)
		shown = append(shown, hex.EncodeToString(sum[:]))
	}
	return shown
}

// Each file of a message to support has its own card with the bytes that would go, a picture as a picture and a text
// with its control characters written out, and the approval names every one of them.
func TestSupportFilesAreApprovedWhereEachIsShown(t *testing.T) {
	world := newTestApproverWorld(t)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\n\x1b[2Jdone"), []byte("second file\n"), testApprovalPng}}
	world.approver = world.approver.WithSupportFiles(files)
	identity := world.sidecar.currentIdentity()
	request := world.put(identity.SidecarId, testSupportFilesAction(t, files), "")
	key, keyId := addTestPresenceKey(t, world.authority)
	// this device's member registered it, as an own request's approval takes
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	seen := []byte{}
	decide := func(decision *SidecarRequestDecision) error {
		decision.RequestSha256 = request.Sha256Hex()
		return world.approver.Decide(t.Context(), request.ApprovalId(), decision, SidecarActConfirmed, testPresenceCheck(t, key, keyId, &seen))
	}

	item := world.item(request.ApprovalId())
	if item.Render.Unshown || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) || item.Files == nil ||
		item.Files.Withheld != "" || len(item.Files.Files) != 3 {
		t.Fatalf("the item: %+v, %v", item, item.Render.Compute.Withheld)
	}
	if card := item.Files.Files[1]; card.Index != 1 || card.Name != `second\u{202E}.txt` || card.Type != ApprovalFileText || card.Bytes != 12 || card.InText {
		t.Fatalf("the second file's card: %+v", card)
	}
	if text := item.Render.Text(); strings.Contains(text, "step 3 failed") || !strings.Contains(text, "file 3 is an image") {
		t.Fatalf("the card's text: %s", text)
	}
	first, err := world.approver.File(t.Context(), request.ApprovalId(), 0)
	if err != nil || !slices.Equal(first.Lines, []string{"step 3 failed", `\u{001B}[2Jdone`}) || first.Image != nil {
		t.Fatalf("the first file: %+v, %v", first, err)
	}
	picture, err := world.approver.File(t.Context(), request.ApprovalId(), 2)
	if err != nil || !bytes.Equal(picture.Image, testApprovalPng) || picture.Lines != nil || picture.Type != ApprovalFilePng {
		t.Fatalf("the image: %+v, %v", picture, err)
	}
	for _, index := range []int{-1, 3} {
		if _, err := world.approver.File(t.Context(), request.ApprovalId(), index); !errors.Is(err, ErrApprovalFileUnknown) {
			t.Errorf("file %d: %v", index, err)
		}
	}

	shown := testFilesShown(files)
	for name, named := range map[string][]string{
		"none": nil, "one missing": shown[:2], "another order": {shown[1], shown[0], shown[2]}, "one more": append(slices.Clone(shown), shown[0]),
	} {
		if err := decide(&SidecarRequestDecision{Decision: SidecarDecisionApprove, FilesShown: named}); !errors.Is(err, ErrApprovalFilesUnshown) || !errors.Is(err, ErrApprovalUnshown) {
			t.Errorf("an approval naming %s: %v", name, err)
		}
	}
	if err := decide(&SidecarRequestDecision{Decision: SidecarDecisionDeny, FilesShown: shown}); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Errorf("a denial naming files: %v", err)
	}

	// a file that changed as it waited is shown and approved nowhere
	held := files.files[1]
	files.files[1] = []byte("second fild\n")
	if changed := world.item(request.ApprovalId()); !slices.Equal(changed.Decisions, []string{SidecarDecisionDeny}) || changed.Files.Withheld != "file 2 is not on this device as the request names it" {
		t.Errorf("a changed file: %v, %+v", changed.Decisions, changed.Files)
	}
	if _, err := world.approver.File(t.Context(), request.ApprovalId(), 1); !errors.Is(err, ErrApprovalFileUnknown) {
		t.Errorf("a changed file read: %v", err)
	}
	if err := decide(&SidecarRequestDecision{Decision: SidecarDecisionApprove, FilesShown: shown}); !errors.Is(err, ErrApprovalFilesUnshown) {
		t.Errorf("an approval of a changed file: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions were filed", world.decisionCount())
	}
	files.files[1] = held
	if err := decide(&SidecarRequestDecision{Decision: SidecarDecisionApprove, FilesShown: shown}); err != nil {
		t.Fatal(err)
	}
	if decision := world.lastDecision(); !decision.Binds(request) || decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) {
		t.Fatalf("the decision: %+v", decision.Decision)
	}

	// a request that names no file takes none
	dns := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	if err := world.approver.Decide(t.Context(), dns.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: dns.Sha256Hex(), FilesShown: shown}, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Errorf("files named on a dns_set: %v", err)
	}
}

// The card's own text holds a text file for a surface that shows it whole; past the bound it does not, and says so by
// the card.
func TestSupportFileTextInTheCard(t *testing.T) {
	world := newTestApproverWorld(t)
	long := bytes.Repeat([]byte("x"), DefaultApprovalComputeRenderSettings().TextMaxByteCount+1)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\nstep 4 skipped"), long}}
	world.approver = world.approver.WithSupportFiles(files).WithFileText()
	request := world.put(world.sidecar.currentIdentity().SidecarId, testSupportFilesAction(t, files), "")
	item := world.item(request.ApprovalId())
	text := item.Render.Text()
	if !item.Files.Files[0].InText || item.Files.Files[1].InText || !strings.Contains(text, "    | step 3 failed\n    | step 4 skipped") || strings.Contains(text, "xxxx") {
		t.Fatalf("%+v, %+v: %s", item.Files.Files[0], item.Files.Files[1], text)
	}
}

// Another device of the member's holds none of the bytes: it names the device that does, or says that no device can show
// them, and denies alone.
func TestSupportFilesOnAnotherDevice(t *testing.T) {
	world := newTestApproverWorld(t)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\n")}}
	// this device's own outbox is not asked for another's message
	world.approver = world.approver.WithSupportFiles(files)
	world.approver.deviceNames = testWhereNames{world.requesterId: "Sam's laptop"}
	request := world.put(world.requesterId, testSupportFilesAction(t, files), "")
	check := func(when string, want string) {
		t.Helper()
		item := world.item(request.ApprovalId())
		if !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || item.Files.Withheld != want || !strings.Contains(item.Render.Text(), want) ||
			len(item.Files.Files) != 1 {
			t.Fatalf("%s: %v, %+v", when, item.Decisions, item.Files)
		}
		err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(), FilesShown: testFilesShown(files)}, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrApprovalFilesUnshown) || world.decisionCount() != 0 {
			t.Fatalf("%s, an approval: %v", when, err)
		}
	}
	check("from a sidecar that approves nothing", "its files are on sidecar "+world.requesterId.String()+", which takes no approvals, so no support conversation's card can show them whole: it can only be denied")
	world.authority.stateLock.Lock()
	world.authority.sidecars[world.requesterId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: world.requesterId.Bytes(), MemberId: world.memberId.Bytes()}, MemberId: world.memberId}
	world.authority.stateLock.Unlock()
	check("from the laptop", "its files are on Sam's laptop, the device that asks, where alone the support conversation's card can show them whole: approve it there")
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatalf("a denial: %v", err)
	}
}

// A page shows no file, so its card says so and offers no approval.
func TestSupportFilesOnAPageAreDeniedAlone(t *testing.T) {
	world := newTestApproverWorld(t)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\n")}}
	world.approver = world.approver.WithSupportFiles(files)
	world.put(world.sidecar.currentIdentity().SidecarId, testSupportFilesAction(t, files), "")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	channel.approver = func() (*ApprovalApprover, error) { return world.approver, nil }
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || slices.Contains(view.Items[0].Decisions, SidecarDecisionApprove) || !strings.Contains(view.Items[0].Text, "not shown in a browser") {
		t.Fatalf("the page's card: %+v, %v", view, err)
	}
}

// A file changed between the check that lets the message's body leave and its own post stays on the device.
func TestSupportApprovedFileIsHeldToItsHashAsItLeaves(t *testing.T) {
	world := newTestSupportWorld(t)
	args := world.harnessArgs("the build log is attached", testSupportCleanRun("f"))
	args.Files = []*SupportFile{{Name: "build.log", Data: []byte("step 3 failed\n")}, {Name: "notes.txt", Data: []byte("second\n")}}
	result, err := world.send(args)
	if err != nil {
		t.Fatal(err)
	}
	world.service.onEntry = func() {
		store, err := world.client.supportStore()
		if err == nil {
			err = supportWriteStoreFile(store, supportOutboxName(result.ClientRef, ".2"), []byte("another\n"))
		}
		if err != nil {
			t.Error(err)
		}
	}
	world.host.approved = true
	world.pass()
	world.pass()
	if want := []string{result.ClientRef + "-1"}; len(world.service.snapshot()) != 1 || !slices.Equal(world.service.attachments, want) {
		t.Fatalf("%d posts, the files %v, not %v", len(world.service.snapshot()), world.service.attachments, want)
	}
	if outbox := world.outbox(); len(outbox) != 1 || outbox[0].State != supportPageOutboxNotSent {
		t.Fatalf("the outbox: %+v", outbox)
	}
}

// The real outbox: a waiting message's files read back as they were sent, by the place the action gives them, until it
// is decided; and a file changed after its approval never leaves.
func TestSupportOutboxHoldsAnApprovedFileToItsHash(t *testing.T) {
	for _, change := range []bool{false, true} {
		world := newTestSupportWorld(t)
		args := world.harnessArgs("the build log is attached", testSupportCleanRun("f"))
		args.Files = []*SupportFile{{Name: "build.log", Data: []byte("step 3 failed\n")}, {Name: "screen.png", Data: testApprovalPng}}
		result, err := world.send(args)
		if err != nil || result.Outcome != SupportOutcomeApprovalPending {
			t.Fatalf("%+v, %v", result, err)
		}
		stored, err := ParseStoredCanonicalAction(world.host.requests[0].Canonical)
		if err != nil {
			t.Fatal(err)
		}
		support := stored.Action.GetSupport()
		source := &supportApprovalFiles{support: func() (*SupportClient, error) { return world.client, nil }}
		for i, file := range args.Files {
			data, err := source.ApprovalSupportFile(t.Context(), support.GetClientRef(), i, support.GetFiles()[i])
			if err != nil || !bytes.Equal(data, file.Data) {
				t.Fatalf("file %d: %q, %v", i, data, err)
			}
		}
		if _, err := source.ApprovalSupportFile(t.Context(), support.GetClientRef(), 2, support.GetFiles()[0]); err == nil {
			t.Fatal("a file past the message's was read")
		}
		if _, err := source.ApprovalSupportFile(t.Context(), support.GetClientRef(), 1, support.GetFiles()[0]); err == nil {
			t.Fatal("an image was read as the text the action names")
		}
		if change {
			store, err := world.client.supportStore()
			if err != nil {
				t.Fatal(err)
			}
			if err := supportWriteStoreFile(store, supportOutboxName(result.ClientRef, ".1"), []byte("step 3 passed\n")); err != nil {
				t.Fatal(err)
			}
		}
		world.host.approved = true
		world.pass()
		world.pass()
		posts := world.service.snapshot()
		if change {
			if len(posts) != 0 || len(world.service.attachments) != 0 {
				t.Fatalf("a changed file: %d posts", len(posts))
			}
			stubs, err := world.client.List(nil)
			if err != nil || len(stubs) != 1 || len(stubs[0].NotSent) != 1 {
				t.Fatalf("a changed file is not shown as not sent: %+v, %v", stubs, err)
			}
			continue
		}
		if len(posts) != 1 || len(world.service.attachments) != 2 || posts[0].tier != string(SupportTierReleased) {
			t.Fatalf("%d posts, %d attachments", len(posts), len(world.service.attachments))
		}
		if _, err := source.ApprovalSupportFile(t.Context(), support.GetClientRef(), 0, support.GetFiles()[0]); err == nil {
			t.Fatal("a file of a message that no longer waits was read")
		}
	}
}

// A computer's own unlock approves a message that its agent wrote with files, as the list offers it: once the person was
// shown each file whole, by the review that every list gives, whether or not its card holds the files' lines. Without a
// file named no prompt could appear, and a file that changed as the prompt stood is not approved.
func TestSupportFilesAreApprovedByThisComputersUnlock(t *testing.T) {
	world := newTestUnlockWorld(t)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\n"), testApprovalPng}}
	world.approver, world.remote = world.approver.WithSupportFiles(files), world.remote.WithSupportFiles(files)
	own := world.put(world.hostId, testSupportFilesAction(t, files), "")
	item := world.listed(world.remote, own.ApprovalId())
	if item.Channel != ApprovalChannelUnlock || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) || item.Review == "" ||
		len(item.Code) != approvalCodeCount || item.UnlockRefused != "" || item.Files == nil || len(item.Files.Files) != 2 || item.Files.Withheld != "" {
		t.Fatalf("listed as %+v with %+v", item, item.Files)
	}
	whole := world.listed(world.remote.WithFileText(), own.ApprovalId())
	if !whole.Files.Files[0].InText || !strings.Contains(whole.Render.Text(), "step 3 failed") || whole.Review != item.Review {
		t.Fatalf("a card with the files' lines: %+v, review %s beside %s", whole.Files.Files[0], whole.Review, item.Review)
	}
	if terminal := world.listed(world.approver, own.ApprovalId()); terminal.Channel != ApprovalChannelUnlock || terminal.Review != item.Review {
		t.Errorf("the terminal lists %+v", terminal)
	}

	shown := testFilesShown(files)
	for name, named := range map[string][]string{"none": nil, "one missing": shown[:1], "another order": {shown[1], shown[0]}} {
		if asked, err := world.remote.UnlockAsk(t.Context(), own.ApprovalId(), named); asked != nil || !errors.Is(err, ErrApprovalFilesUnshown) {
			t.Errorf("asked with %s named: %+v, %v", name, asked, err)
		}
	}
	asked, err := world.remote.WithFileText().UnlockAsk(t.Context(), own.ApprovalId(), shown)
	if err != nil || asked.Review != item.Review || asked.Code != item.Code || asked.Act != "send a message to URnetwork's support with 2 files" {
		t.Fatalf("asked %+v, %v", asked, err)
	}
	held := files.files[0]
	files.files[0] = []byte("step 3 passed\n")
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); !errors.Is(err, ErrApprovalUnlockChanged) || world.decisionCount() != 0 {
		t.Errorf("a file that changed behind the prompt: %v", err)
	}
	changed := world.listed(world.remote, own.ApprovalId())
	if changed.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || !slices.Equal(changed.Decisions, []string{SidecarDecisionDeny}) || changed.Review != "" ||
		changed.UnlockRefused != ApprovalsUnlockUnshown || !slices.Equal(changed.Instead, []string{"presence"}) {
		t.Errorf("a changed file is listed as %+v", changed)
	}
	files.files[0] = held
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err != nil || world.decisionCount() != 1 || !world.lastDecision().Binds(own) {
		t.Fatalf("approved: %v, %d decisions", err, world.decisionCount())
	}
}

// approvals.unlock asks the person only once the app named each file as shown, and its list names them without a line of
// theirs, which approvals.file alone answers.
func TestApprovalsUnlockTakesTheFilesShown(t *testing.T) {
	world := newTestUnlockWorld(t)
	files := &testApprovalFiles{files: [][]byte{[]byte("step 3 failed\n")}}
	world.remote = world.remote.WithSupportFiles(files)
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	core, instance, _ := newIdentityTestSidecar(t)
	core.instance = instance
	method := DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
		Unlock:       func() PersonUnlock { return unlock },
		Approver:     func(*Sidecar) (DaemonApprovalsUnlockClient, error) { return world.remote, nil },
	})[0]
	own := world.put(world.hostId, testSupportFilesAction(t, files), "")
	item := world.listed(world.remote, own.ApprovalId())
	if strings.Contains(item.Render.Text(), "step 3 failed") {
		t.Errorf("the list holds the file: %s", item.Render.Text())
	}
	call := func(filesShown []string) chan testApprovalsUnlockAnswer {
		params, err := json.Marshal(&DaemonApprovalsUnlockParams{ApprovalId: own.ApprovalId(), Review: item.Review, FilesShown: filesShown})
		if err != nil {
			t.Fatal(err)
		}
		answers := make(chan testApprovalsUnlockAnswer, 1)
		go func() {
			result, err := method.Handler(t.Context(), &DaemonCall{
				Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: params, NetworkId: testNetworkId, Sidecar: core,
				Confirmed: true, SessionDone: make(chan struct{}),
			})
			reply, _ := result.(*DaemonApprovalsUnlockReply)
			answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
		}()
		return answers
	}
	if answer := <-call(nil); answer.err != nil || answer.reply.Refused != ApprovalsUnlockUnshown || len(unlock.prompts) != 0 {
		t.Fatalf("no file named: %+v, %v", answer.reply, answer.err)
	}
	answers := call(testFilesShown(files))
	shown := <-unlock.prompts
	if shown.Act != "send a message to URnetwork's support with 1 file" || shown.Code != item.Code {
		t.Errorf("the prompt: %+v", shown.PersonUnlockPrompt)
	}
	shown.answer <- nil
	if answer := <-answers; answer.err != nil || !answer.reply.Approved || world.decisionCount() != 1 || !world.lastDecision().Binds(own) {
		t.Fatalf("approved: %+v, %v", answer.reply, answer.err)
	}
}
