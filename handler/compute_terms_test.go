package handler

// GET and POST /compute/terms (compute_terms.go; BAL-M13-03; DESIGN-COMPUTE §14.3, §21.9): both registered; the answer
// carrying the clause published whole, who accepted each clause and when, and whether the caller may accept; a POST
// refused before any store for a stale version, a clause this build does not publish, another clause, a malformed body
// and a caller naming no member; and, through the frame, an Owner's acceptance refused terms_unpublished while this
// build publishes no clause. The acceptance itself, its projection flag and a rebuild run on the private stack
// (server/computet3/compute_terms_t3_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic published clause, test only.
func testComputeTermsClause(version int64) func() *model.ComputeTermsClauseText {
	return func() *model.ComputeTermsClauseText {
		return &model.ComputeTermsClauseText{Clause: model.ComputeTermsClauseWebSearch, Version: version, Text: "A synthetic clause, test only."}
	}
}

func TestTermsRoutesAreRegistered(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if computeApiHandlerOf(method, "/compute/terms") == nil {
			t.Errorf("%s /compute/terms answers not_built", method)
		}
	}
}

// The answer carries the published clause's version and whole text, each accepted clause with its member and its time
// in Unix milliseconds, and may_accept for an Owner or an Admin alone; no clause published answers null.
func TestTermsAnswerCarriesTheClauseWhoAndWhen(t *testing.T) {
	memberId := operator.Id(sidecar.NewId())
	acceptTime := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	view := &controller.ComputeTermsView{
		TermsVersion:    1,
		WebSearchClause: testComputeTermsClause(3)(),
		Accepted: []*model.ComputeTerms{
			{Clause: model.ComputeTermsClauseWebSearch, TermsVersion: 2, UserId: memberId, AcceptTime: acceptTime},
		},
	}
	for role, mayAccept := range map[bridge.MemberRole]bool{
		bridge.MemberRole_MEMBER_ROLE_OWNER:         true,
		bridge.MemberRole_MEMBER_ROLE_ADMIN:         true,
		bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN: false,
		bridge.MemberRole_MEMBER_ROLE_MEMBER:        false,
	} {
		encoded, err := json.Marshal(computeTermsAnswerOf(view, testComputeMemberDevice(role), false))
		if err != nil {
			t.Fatal(err)
		}
		answer := map[string]any{}
		if err := json.Unmarshal(encoded, &answer); err != nil {
			t.Fatal(err)
		}
		if answer["may_accept"] != mayAccept || answer["terms_version"] != float64(1) {
			t.Errorf("%s: %s", role, encoded)
		}
		clause, _ := answer["web_search_clause"].(map[string]any)
		accepted, _ := answer["accepted"].([]any)
		if clause["version"] != float64(3) || clause["text"] != "A synthetic clause, test only." || len(accepted) != 1 {
			t.Fatalf("%s: %s", role, encoded)
		}
		row := accepted[0].(map[string]any)
		if row["clause"] != "web_search" || row["version"] != float64(2) || row["member_id"] != memberId.String() || row["accept_time_ms"] != float64(acceptTime.UnixMilli()) {
			t.Errorf("the accepted row: %v", row)
		}
	}
	// a device of a network whose log is on its own devices reads the terms, and is told that its owner's sign-in accepts
	sidecarId := operator.Id(sidecar.NewId())
	device := &ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true}
	for caller, signIn := range map[*ComputeApiCaller]bool{device: true, testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER): false} {
		if refusal := computeApiTermsRead(caller); refusal != nil {
			t.Fatalf("a device may not read the terms: %+v", refusal)
		}
		if answer := computeTermsAnswerOf(view, caller, false); answer.MayAccept || answer.OwnerSignIn != signIn {
			t.Errorf("a device, Community %t, reads %+v", caller.Community, answer)
		}
	}
	view.WebSearchClause = nil
	view.Accepted = []*model.ComputeTerms{}
	encoded, _ := json.Marshal(computeTermsAnswerOf(view, testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER), false))
	if string(encoded) != `{"terms_version":1,"web_search_clause":null,"accepted":[],"may_accept":true,"search_open":false}` {
		t.Errorf("no clause published answers %s", encoded)
	}
}

// The broker's word is asked, and answered, only for a network that accepted the clause published now: with none
// published, none accepted or an older version accepted, searches are not open, and nobody is asked.
func TestTermsSayWhetherSearchIsOpen(t *testing.T) {
	networkId := operator.Id(sidecar.NewId())
	accepted := func(version int64) []*model.ComputeTerms {
		return []*model.ComputeTerms{{Clause: model.ComputeTermsClauseWebSearch, TermsVersion: version, UserId: operator.Id(sidecar.NewId())}}
	}
	for label, test := range map[string]struct {
		clause   *model.ComputeTermsClauseText
		accepted []*model.ComputeTerms
		broker   bool
		asked    int
		open     bool
	}{
		"none published":           {accepted: accepted(3), broker: true},
		"none accepted":            {clause: testComputeTermsClause(3)(), broker: true},
		"an older one accepted":    {clause: testComputeTermsClause(3)(), accepted: accepted(2), broker: true},
		"accepted, the broker no":  {clause: testComputeTermsClause(3)(), accepted: accepted(3), asked: 1},
		"accepted, the broker yes": {clause: testComputeTermsClause(3)(), accepted: accepted(3), broker: true, asked: 1, open: true},
	} {
		asked := 0
		open := computeTermsSearchOpen(func(_ operator.Env, _ context.Context, id operator.Id) bool {
			asked += 1
			return id == networkId && test.broker
		})
		view := &controller.ComputeTermsView{TermsVersion: 1, WebSearchClause: test.clause, Accepted: test.accepted}
		if got := open.of(nil, t.Context(), networkId, view); got != test.open || asked != test.asked {
			t.Errorf("%s: open %t after %d questions, want %t after %d", label, got, asked, test.open, test.asked)
		}
	}
}

// A POST is refused before any store is asked: terms_changed for a version not the one published now, so a person
// accepts only the text they were shown; terms_unpublished where this build publishes none; bad_request for another
// clause, a version below 1 or a body with another field; role_required for a caller naming no member.
func TestAcceptTermsRefusesAStaleVersion(t *testing.T) {
	owner := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	refusal := func(err error) *ComputeApiRefusal {
		var refused *ComputeApiRefusal
		if !errors.As(err, &refused) {
			t.Fatalf("not a refusal: %v", err)
		}
		return refused
	}
	// a nil env: anything that reached a store would fail the test
	var env operator.Env
	_, post := NewComputeTermsHandlers(nil, testComputeTermsClause(3))
	answer, err := post(env, context.Background(), owner, &ComputeApiRequest{Body: []byte(`{"clause":"web_search","version":2}`)})
	if refused := refusal(err); answer != nil || refused.Status != http.StatusConflict || refused.Code != ComputeApiRefusalTermsChanged {
		t.Errorf("a stale version: %+v", refused)
	}
	_, unpublished := NewComputeTermsHandlers(nil, func() *model.ComputeTermsClauseText { return nil })
	_, err = unpublished(env, context.Background(), owner, &ComputeApiRequest{Body: []byte(`{"clause":"web_search","version":1}`)})
	if refused := refusal(err); refused.Status != http.StatusConflict || refused.Code != ComputeApiRefusalTermsUnpublished {
		t.Errorf("no clause published: %+v", refused)
	}
	for _, body := range []string{
		`{"clause":"compute","version":3}`, `{"clause":"web_search","version":0}`, `{"clause":"web_search"}`,
		`{"clause":"web_search","version":3,"user_id":"x"}`, `{"version":3}`,
	} {
		_, err := post(env, context.Background(), owner, &ComputeApiRequest{Body: []byte(body)})
		if refused := refusal(err); refused.Status != http.StatusBadRequest || refused.Code != ComputeApiRefusalBadRequest {
			t.Errorf("%s: %+v", body, refused)
		}
	}
	noMember := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	noMember.MemberId = nil
	_, err = post(env, context.Background(), noMember, &ComputeApiRequest{Body: []byte(`{"clause":"web_search","version":3}`)})
	if refused := refusal(err); refused.Status != http.StatusForbidden || refused.Code != ComputeApiRefusalRoleRequired {
		t.Errorf("a caller naming no member: %+v", refused)
	}
	// through the frame, the build's own handler: an Owner's acceptance while this build publishes no clause, or, once
	// the release's text is in, of a version nobody was shown
	version, want := int64(1), ComputeApiRefusalTermsUnpublished
	if clause := model.ComputeTermsWebSearchClause(); clause != nil {
		version, want = clause.Version+1, ComputeApiRefusalTermsChanged
	}
	route := testComputeApiRoute(t, http.MethodPost, "/compute/terms")
	served := route.Serve(context.Background(), owner, nil, fmt.Appendf(nil, `{"clause":"web_search","version":%d}`, version))
	if code, _ := testComputeApiCode(t, served); served.Status != http.StatusConflict || code != want {
		t.Errorf("the registered route answers %d %s, want %s", served.Status, code, want)
	}
}
