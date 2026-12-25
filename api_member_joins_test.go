//go:build !ios_extension

package sidecar

// GET /network/member-invite-joins on every leg, as api_waiting_test.go holds GET /sidecar/waiting.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The route is read page after page with the device's own credential, and pages that are not the route's are refused
// whole: a list cut short would take a waiting person off ur approve's.
func TestSidecarApiReadsEveryPageOfJoins(t *testing.T) {
	sidecarIds := []Id{{1}, {2}, {3}}
	memberId, inviteId, mac := Id{8}, Id{9}, bytes.Repeat([]byte{7}, 32)
	row := func(sidecarId Id, member Id, invite Id, mac []byte) string {
		return `{"sidecar_id":"` + sidecarId.String() + `","member_id":"` + member.String() + `","invite_id":"` + invite.String() +
			`","mac":"` + base64.StdEncoding.EncodeToString(mac) + `","create_time":"2026-03-04T05:06:07Z"}`
	}
	page := func(more string, rows ...string) string {
		return `{"unverified_joins":[` + strings.Join(rows, ",") + `]` + more + `}`
	}
	const more = `,"more":true`
	first := page(more, row(sidecarIds[0], memberId, inviteId, mac), row(sidecarIds[1], memberId, inviteId, mac))
	answers := func(pages ...string) *scriptedApiTransport {
		transport := &scriptedApiTransport{}
		count := 0
		transport.answer = func(request *http.Request, _ []byte) (*http.Response, error) {
			body := pages[min(count, len(pages)-1)]
			count += 1
			return syntheticResponse(request, http.StatusOK, body, nil), nil
		}
		return transport
	}

	transport := answers(first, page("", row(sidecarIds[2], memberId, inviteId, mac)))
	joins, err := newTestSidecarApi(t, transport).MemberInviteJoins(t.Context())
	if err != nil || len(joins) != 3 {
		t.Fatalf("%d joins, %v", len(joins), err)
	}
	for i, join := range joins {
		if join.SidecarId != sidecarIds[i] || join.MemberId != memberId || join.InviteId != inviteId || !bytes.Equal(join.Mac, mac) {
			t.Errorf("join %d: %+v", i, join)
		}
	}
	urls := []string{}
	for _, request := range transport.requests {
		urls = append(urls, request.Method+" "+strings.TrimPrefix(request.URL.String(), validSidecarSettings().ApiUrl))
		if request.Header.Get("Authorization") != "Bearer "+testByJwt {
			t.Errorf("%s has %d authorizations", request.URL, len(request.Header.Values("Authorization")))
		}
	}
	if want := []string{"GET /network/member-invite-joins", "GET /network/member-invite-joins?after=" + sidecarIds[1].String()}; !slices.Equal(urls, want) {
		t.Errorf("asked %q, want %q", urls, want)
	}

	if joins, err := newTestSidecarApi(t, answers(page(""))).MemberInviteJoins(t.Context()); err != nil || len(joins) != 0 {
		t.Errorf("nobody asks: %+v %v", joins, err)
	}
	for name, pages := range map[string][]string{
		"no list":             {`{}`},
		"a null":              {page("", "null")},
		"no device":           {page("", row(Id{}, memberId, inviteId, mac))},
		"no member":           {page("", row(sidecarIds[0], Id{}, inviteId, mac))},
		"no invite":           {page("", row(sidecarIds[0], memberId, Id{}, mac))},
		"half a mac":          {page("", row(sidecarIds[0], memberId, inviteId, mac[:16]))},
		"an empty page":       {page(more)},
		"the same page again": {first},
		"a page too large":    {page("", slices.Repeat([]string{row(sidecarIds[0], memberId, inviteId, mac)}, memberJoinsMaxCount+1)...)},
	} {
		if joins, err := newTestSidecarApi(t, answers(pages...)).MemberInviteJoins(t.Context()); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %d joins, %v", name, len(joins), err)
		}
	}
	var refusal *SidecarApiError
	if _, err := newTestSidecarApi(t, answerWith(http.StatusForbidden, `no`)).MemberInviteJoins(t.Context()); !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden {
		t.Errorf("a member who may not invite: %v", err)
	}
}
