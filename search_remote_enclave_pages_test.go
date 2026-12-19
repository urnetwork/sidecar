//go:build !ios_extension && !sidecar_http && !js

// Real remote page requests on a signed enclave designation with held
// test documents. The server must withhold revoked and unrelated data.
package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Inspect the admission sent to the held corpus by the actual handler.
type testIndexerSearchPage struct {
	t       *testing.T
	held    *testSearchRemoteCorpus
	state   *ConfigState
	guest   Id
	mailbox Id
	witness memberSearchMailboxSeat
}

// A mixed request must never even ask the corpus for a denied ref.
func (self *testIndexerSearchPage) Open(ctx context.Context, query *searchRemoteQuery, refs []searchRemoteRefAsk) (searchRemoteView, []searchRemoteRefRow, error) {
	self.t.Helper()
	if len(refs) != 1 || refs[0].repoId != self.mailbox || refs[0].mailbox == nil || !refs[0].mailbox(self.state, self.guest, self.mailbox) {
		self.t.Fatal("unexpected serving scope")
	}
	self.witness = refs[0].mailbox
	return self.held.Open(ctx, query, refs)
}

// Admit page zero for one owner. Refuse a repeated page and its next
// page after withdrawal, and refuse the old incarnation on replacement.
func TestIndexerMailboxSearchPages(t *testing.T) {
	for _, replace := range []bool{false, true} {
		world := newTestIndexerGrantWorld(t)
		plan := testIndexerSeat(t, world)
		net := world.net
		team := &testConfigSearchTeam{net: net.testConfigNet}
		fixture := newTestSearchRemoteServer(t, team, testConfigDevice{sidecarId: plan.SidecarId})
		fixture.server.args.Services = world.grant.Services
		fixture.settings.RemoteServe = true
		page := &testIndexerSearchPage{t: t, held: fixture.corpus, state: net.log.State(), guest: plan.SidecarId, mailbox: world.mailbox}
		fixture.server.corpus = page
		docs := []*testSearchRemoteDoc{}
		for i := 0; i < 60; i++ {
			docs = append(docs, &testSearchRemoteDoc{label: string(rune(0x3600 + i)), timeMs: int64(9000 - i), version: 1, matches: true, textHeld: true})
		}
		other := testConfigId("owner mailbox")
		fixture.corpus.serveText(world.mailbox, 5, docs...)
		fixture.corpus.serveText(other, 6, testSearchRemoteDocs("not shared", 9001)...)
		first := testSearchRemoteRequest(t, fixture.wire, 181, 0, "plan", world.mailbox, other)
		next := testSearchRemoteRequest(t, fixture.wire, 181, 1, "")
		ask := func(body []byte) ([]byte, error) {
			return fixture.server.Handle(t.Context(), &SubprotocolRequest{
				SourceId: NewId(), MessageType: protocol.MessageType_SEARCH, Body: body,
				Peer: &SubprotocolPeerIdentity{SidecarId: net.sponsorDevice.sidecarId, IdentityPublicKey: net.sponsorDevice.publicKey()},
			})
		}
		body, err := ask(first)
		reply, ok := searchRemoteParseReply(body, 1, 181, 0, fixture.wire)
		if err != nil || !ok || len(reply.GetHits()) == 0 || len(reply.GetCoverage()) != 2 ||
			!searchRemoteServes(protocol.SearchServed(reply.GetCoverage()[0].GetServed())) ||
			searchRemoteServes(protocol.SearchServed(reply.GetCoverage()[1].GetServed())) || page.witness == nil {
			t.Fatal("mixed first page omitted the owner or disclosed an unseated mailbox", err)
		}
		if replace {
			replacement := net.incarnation("replacement between search pages")
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(replacement, plan.Consent.EnclaveId))
		} else if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); err != nil {
			t.Fatal(err)
		}
		if page.witness(page.state, page.guest, page.mailbox) {
			t.Fatal("the original view survived lost authority")
		}
		for n, request := range [][]byte{first, next} {
			body, err := ask(request)
			if replace {
				code, ok := SubprotocolErrorCode(err)
				if err == nil || !ok || code != protocol.ErrorCode_ERR_PERMISSION_DENIED || len(body) != 0 {
					t.Fatal("a replaced guest still answered", n, err)
				}
			} else {
				reply, ok := searchRemoteParseReply(body, 1, 181, uint32(n), fixture.wire)
				if err != nil || !ok || reply.GetStatus() != uint32(protocol.SearchStatus_SEARCH_CURSOR_EXPIRED) || len(reply.GetHits()) != 0 || fixture.corpus.openViews != 0 {
					t.Fatal("a withdrawn seat still answered", n, err)
				}
			}
		}
	}
}
