//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

func testMailDraft(subject string) *MailDraft {
	return &MailDraft{
		Id: NewId(), Kind: "reply", From: "bo@acme.root.example", To: []string{"lee@post.example", "not one yet"}, Bcc: []string{"c@x.example"},
		Subject: subject, Text: "Hi Lee,\n<b> & \u00e9", InReplyTo: "b@x.example", References: []string{"a@x.example"}, ReplySubject: "Lease", LeavesFiles: true, MaybeSent: true,
		MissingFiles: []string{"Lease.pdf"},
	}
}

func testMailDraftSubjects(t *testing.T, client *MailClient) string {
	t.Helper()
	drafts, err := client.Drafts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	subjects := []string{}
	for _, draft := range drafts {
		subjects = append(subjects, draft.Subject)
	}
	return strings.Join(subjects, ",")
}

// A draft is there after the app closed, whole and sealed with the mail component's files, the one kept last first, and
// is gone once it is dropped.
func TestMailDraftIsKept(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	client, ctx := world.client, t.Context()
	first, second := testMailDraft("first"), testMailDraft("second")
	for _, draft := range []*MailDraft{first, second, first} {
		if err := client.KeepDraft(ctx, draft); err != nil {
			t.Fatal(err)
		}
	}
	drafts, err := client.Drafts(ctx)
	if err != nil || len(drafts) != 2 {
		t.Fatalf("%d drafts: %v", len(drafts), err)
	}
	for _, draft := range drafts {
		want := map[Id]*MailDraft{first.Id: first, second.Id: second}[draft.Id]
		if draft.UpdatedMillis == 0 || want == nil {
			t.Fatalf("a draft is %+v", draft)
		}
		copied := *draft
		copied.UpdatedMillis = 0
		if a, b := testMailDraftText(t, &copied), testMailDraftText(t, want); a != b {
			t.Errorf("%s came back as %s", b, a)
		}
	}
	if err := client.DropDraft(ctx, second.Id); err != nil {
		t.Fatal(err)
	}
	if err := client.DropDraft(ctx, second.Id); err != nil {
		t.Errorf("a draft that is gone: %v", err)
	}
	if subjects := testMailDraftSubjects(t, client); subjects != "first" {
		t.Errorf("the drafts are %s", subjects)
	}
	many := make([]string, DefaultMailDraftSettings().FileMaxCount+1)
	for _, draft := range []*MailDraft{nil, {}, {Id: NewId(), About: "somewhere"}, {Id: NewId(), MissingFiles: many}} {
		if err := client.KeepDraft(ctx, draft); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%+v is kept: %v", draft, err)
		}
	}
}

func testMailDraftText(t *testing.T, draft *MailDraft) string {
	t.Helper()
	data, err := mailRemoteJson(draft)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Past the bounds nothing is kept, and what was kept before stays.
func TestMailDraftBounds(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	client, ctx := world.client, t.Context()
	client.settings.Draft = &MailDraftSettings{MaxCount: 2, MaxByteCount: 2048, ErasedTimeout: DefaultMailDraftSettings().ErasedTimeout, FileMaxCount: 1}
	first := testMailDraft("first")
	for _, draft := range []*MailDraft{first, testMailDraft("second")} {
		if err := client.KeepDraft(ctx, draft); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.KeepDraft(ctx, testMailDraft("third")); !errors.Is(err, ErrMailDraftFull) {
		t.Errorf("one more is kept: %v", err)
	}
	long := *first
	long.Text = strings.Repeat("a", 2048)
	if err := client.KeepDraft(ctx, &long); !errors.Is(err, ErrMailDraftFull) {
		t.Errorf("a long one is kept: %v", err)
	}
	again := *first
	again.Subject = "again"
	if err := client.KeepDraft(ctx, &again); err != nil {
		t.Errorf("one of them can't change: %v", err)
	}
	if subjects := testMailDraftSubjects(t, client); !strings.Contains(subjects, "again") || !strings.Contains(subjects, "second") {
		t.Errorf("the drafts are %s", subjects)
	}
}

// A draft of the member who used this device before is nobody's to see, and goes.
func TestMailDraftIsItsMembers(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	client, ctx := world.client, t.Context()
	draft := testMailDraft("theirs")
	data, err := mailRemoteJson(&mailDraftFile{MemberId: NewId(), Draft: draft})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.writeDraft(mailDraftName(draft.Id), data); err != nil {
		t.Fatal(err)
	}
	if subjects := testMailDraftSubjects(t, client); subjects != "" {
		t.Errorf("the drafts are %s", subjects)
	}
	if files, err := client.store.List(mailDraftPrefix); err != nil || len(files) != 0 {
		t.Errorf("%d files stay: %v", len(files), err)
	}
	if err := client.KeepDraft(ctx, testMailDraft("mine")); err != nil {
		t.Fatal(err)
	}
}

// An answer to a message goes with the message once it is erased, and an answer to one this device does not find stays.
func TestMailDraftGoesWithAnErasedMessage(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	client, ctx := world.client, t.Context()
	ref := MailMessageRef{Month: world.month, Id: world.id}
	answer, other, fresh := testMailDraft("answer"), testMailDraft("not found"), testMailDraft("new")
	answer.About = ref.String()
	other.About = MailMessageRef{Month: world.month, Id: NewId()}.String()
	for _, draft := range []*MailDraft{fresh, other, answer} {
		if err := client.KeepDraft(ctx, draft); err != nil {
			t.Fatal(err)
		}
	}
	if subjects := testMailDraftSubjects(t, client); !strings.Contains(subjects, "answer") {
		t.Fatalf("the drafts are %s", subjects)
	}
	world.store.erase(world.month, world.id)
	if erased, err := client.MessagesErased(ctx, []MailMessageRef{{Month: world.month, Id: NewId()}, ref}); err != nil || erased[0] || !erased[1] {
		t.Fatalf("erased is %v: %v", erased, err)
	}
	if subjects := testMailDraftSubjects(t, client); strings.Contains(subjects, "answer") || !strings.Contains(subjects, "not found") || !strings.Contains(subjects, "new") {
		t.Errorf("the drafts are %s", subjects)
	}
	late := testMailDraft("late")
	late.About = ref.String()
	if err := client.KeepDraft(ctx, late); !errors.Is(err, ErrMailDraftErased) {
		t.Errorf("an answer to an erased message is kept: %v", err)
	}
	if files, err := client.store.List(mailDraftPrefix); err != nil || len(files) != 2 {
		t.Errorf("%d files: %v", len(files), err)
	}
}

// A paired device asks its receiver, which has the mail, and throws nothing away while the receiver is out of reach.
func TestMailDraftOnAPairedDevice(t *testing.T) {
	pair := newMailRemoteTestPairOf(t, testMailFileMessage())
	client, ctx := pair.paired.client, t.Context()
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	other := MailMessageRef{Month: ref.Month, Id: NewId()}
	if erased, err := client.MessagesErased(ctx, []MailMessageRef{ref, other}); err != nil || len(erased) != 2 || erased[0] || erased[1] {
		t.Fatalf("erased is %v: %v", erased, err)
	}
	draft := testMailDraft("answer")
	draft.About = ref.String()
	pair.link.set(false, true)
	if err := client.KeepDraft(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if subjects := testMailDraftSubjects(t, client); subjects != "answer" {
		t.Errorf("offline the drafts are %s", subjects)
	}
}
