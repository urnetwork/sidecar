//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A disclosure read and acknowledged on ur.io's page (page_disclosures.go).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// The page's reply to request.
func testDisclosurePageCall(t *testing.T, host *DisclosurePageHost, request map[string]any) *disclosurePageReply {
	t.Helper()
	request["id"] = "d1"
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	reply := &disclosurePageReply{}
	if err := json.Unmarshal(host.HandleJson(t.Context(), encoded), reply); err != nil || reply.Id != "d1" {
		t.Fatalf("%s answered %+v: %v", encoded, reply, err)
	}
	return reply
}

// The listed disclosure of id.
func testDisclosurePageItem(t *testing.T, host *DisclosurePageHost, id string) *DisclosurePageListItem {
	t.Helper()
	reply := testDisclosurePageCall(t, host, map[string]any{"op": DisclosurePageOpList, "locale": "en"})
	if !reply.Ok || reply.Disclosures == nil {
		t.Fatalf("the list: %+v", reply)
	}
	for _, item := range reply.Disclosures.Items {
		if item.Id == id {
			return item
		}
	}
	t.Fatalf("no %s in the page's list", id)
	return nil
}

// Over the real registry and the member's sealed config: the page reads the whole signed text, and only its
// confirmation of exactly that text, with the person's word, lands in the vault. A text revised since asks again.
func TestDisclosurePageAcknowledgesExactlyTheTextShown(t *testing.T) {
	fixture := newTestShownDisclosureWorld(t)
	args := fixture.core.DisclosurePageHostArgs()
	args.Authorized = func() error { return nil }
	host, err := NewDisclosurePageHost(args)
	if err != nil {
		t.Fatal(err)
	}
	if reply := testDisclosurePageCall(t, host, map[string]any{"op": DisclosurePageOpList}); reply.Ok || reply.Code != disclosurePageCodeUnavailable {
		t.Fatalf("a device with no verified policy listed %+v", reply)
	}
	if _, err := fixture.store.Offer(fixture.attest.policy(t, 3)); err != nil {
		t.Fatal(err)
	}
	shown := testDisclosurePageItem(t, host, "inference:local")
	native := fixture.localView(t, "en")
	if shown.Summary == "" || shown.Summary != native.Summary || len(shown.Exposed) != len(native.Exposed) || shown.Acknowledged != 0 {
		t.Fatalf("the page's text is not the policy's: %+v, %+v", shown.ComputeDisclosureView, native)
	}
	ack := func(confirmation string, confirmed bool) *disclosurePageReply {
		return testDisclosurePageCall(t, host, map[string]any{"op": DisclosurePageOpAck, "disclosure": shown.Id,
			"locale": shown.Locale, "confirmation": confirmation, "confirmed": confirmed})
	}
	for name, reply := range map[string]*disclosurePageReply{
		disclosurePageCodeInvalid: ack(shown.Confirmation, false),
		disclosurePageCodeChanged: ack(pageApprovalDigest("another text"), true),
	} {
		if reply.Ok || reply.Code != name {
			t.Errorf("want %s: %+v", name, reply)
		}
	}
	other, err := NewDisclosurePageHost(args)
	if err != nil {
		t.Fatal(err)
	}
	if foreign := testDisclosurePageItem(t, other, shown.Id); foreign.Confirmation == shown.Confirmation {
		t.Fatal("another page's confirmation is taken here")
	}

	// a revision keeps the version, and still voids what the page showed
	if _, err := fixture.store.Offer(fixture.attest.policyWithLocalDisclosure(t, 4, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Revision = native.Revision + 1
		disclosure.Locales[0].Summary = "The test service keeps the receipt in the vault."
	})); err != nil {
		t.Fatal(err)
	}
	if reply := ack(shown.Confirmation, true); reply.Ok || reply.Code != disclosurePageCodeChanged {
		t.Fatalf("a text the policy revised was acknowledged: %+v", reply)
	}
	if fixture.world.config.vault.writeCount != 0 {
		t.Fatal("a refused acknowledgment wrote the vault")
	}
	shown = testDisclosurePageItem(t, host, shown.Id)
	if reply := testDisclosurePageCall(t, host, map[string]any{"op": DisclosurePageOpOpened, "disclosure": shown.Id,
		"locale": shown.Locale, "confirmation": shown.Confirmation}); !reply.Ok {
		t.Fatalf("opening the current text: %+v", reply)
	}
	if fixture.world.config.vault.writeCount != 0 {
		t.Fatal("opening the text acknowledged it")
	}
	if reply := ack(shown.Confirmation, true); !reply.Ok || reply.Disclosures != nil {
		t.Fatalf("the person's acknowledgment: %+v", reply)
	}
	read, err := fixture.world.acks.Read(t.Context())
	if err != nil || read.Versions[shown.Id] != shown.Version || fixture.world.config.vault.writeCount != 1 {
		t.Fatalf("the vault holds %+v: %v", read, err)
	}
	// the acknowledgment changes no word, so the text the page shows stays the one it confirmed
	if after := testDisclosurePageItem(t, host, shown.Id); after.Acknowledged != shown.Version || after.Confirmation != shown.Confirmation {
		t.Fatalf("after the acknowledgment: %+v", after)
	}
}

// Nothing is listed or recorded for a page that does not stand as the member's own device, that lost its standing while
// it read, or that closed, and a request naming any field no operation reads is refused unread.
func TestDisclosurePageRefusesWithoutStanding(t *testing.T) {
	view := &ComputeDisclosureView{Id: "inference:engy", Version: 2, Revision: 1, Locale: "en", Summary: "Synthetic."}
	standing := errors.New("not admitted")
	lists, acks := 0, 0
	args := &DisclosurePageHostArgs{
		List: func(context.Context, string) (*ComputeDisclosureList, error) {
			lists += 1
			return &ComputeDisclosureList{PolicyVersion: 7, Disclosures: []*ComputeDisclosureView{view}}, nil
		},
		Ack: func(_ context.Context, shown ComputeDisclosureShown, origin SidecarActOrigin) error {
			acks += 1
			if origin != SidecarActConfirmed || shown != testShownFromView(view) {
				t.Errorf("acknowledged %+v as %v", shown, origin)
			}
			return ErrDisclosureAckRefused
		},
		Opened: func(context.Context, ComputeDisclosureShown, SidecarActOrigin) error { return nil },
	}
	unset, err := NewDisclosurePageHost(args)
	if err != nil {
		t.Fatal(err)
	}
	args.Authorized = func() error { return standing }
	host, err := NewDisclosurePageHost(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []*DisclosurePageHost{unset, host} {
		if reply := testDisclosurePageCall(t, refused, map[string]any{"op": DisclosurePageOpList}); reply.Ok || reply.Code != disclosurePageCodeUnavailable {
			t.Fatalf("a page with no standing: %+v", reply)
		}
	}
	if lists != 0 {
		t.Fatal("a page with no standing read the disclosures")
	}
	standing = nil
	item := testDisclosurePageItem(t, host, view.Id)
	acknowledge := map[string]any{"op": DisclosurePageOpAck, "disclosure": item.Id, "locale": item.Locale,
		"confirmation": item.Confirmation, "confirmed": true}
	// the device itself may still refuse, as one that is not approval-capable does
	if reply := testDisclosurePageCall(t, host, acknowledge); reply.Ok || reply.Code != disclosurePageCodeRefused || acks != 1 {
		t.Fatalf("a refused acknowledgment: %+v after %d", reply, acks)
	}
	for _, request := range []map[string]any{
		{"op": DisclosurePageOpList, "disclosure": item.Id},
		{"op": DisclosurePageOpList, "confirmed": true},
		{"op": DisclosurePageOpList, "origin": "person"},
		{"op": DisclosurePageOpOpened, "disclosure": item.Id, "locale": "en", "confirmation": item.Confirmation, "confirmed": true},
		{"op": DisclosurePageOpAck, "disclosure": item.Id, "confirmation": item.Confirmation, "confirmed": true},
		{"op": DisclosurePageOpAck, "disclosure": item.Id, "locale": "en", "confirmed": true},
	} {
		if reply := testDisclosurePageCall(t, host, request); reply.Ok || reply.Code != disclosurePageCodeInvalid {
			t.Errorf("%v: %+v", request, reply)
		}
	}
	if reply := testDisclosurePageCall(t, host, map[string]any{"op": "disclosure_forget"}); reply.Code != disclosurePageCodeUnknownOperation {
		t.Errorf("an unknown operation: %+v", reply)
	}
	host.Close()
	if reply := testDisclosurePageCall(t, host, acknowledge); reply.Ok || reply.Code != disclosurePageCodeUnavailable || acks != 1 {
		t.Fatalf("a closed page host: %+v after %d", reply, acks)
	}
	if _, err := NewDisclosurePageHost(&DisclosurePageHostArgs{List: args.List}); err == nil {
		t.Fatal("made a page host that can record nothing")
	}
}
