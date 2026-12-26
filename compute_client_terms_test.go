//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The compute terms on the device (compute_client_terms.go; BAL-M13-03) on a fake api: GET /compute/terms read whole
// into the client's type, who accepted each clause and when, and whether the network accepted the clause published now;
// an answer out of shape, or whose clause text a terminal would act on, refused whole; POST /compute/terms sending the
// version shown, its refusals' codes passed through, and a version no route takes refused before anything is sent.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A terms answer with clause, the clause's JSON or null, and accepted, the accepted rows' JSON.
func testComputeTermsBody(clause string, accepted string) string {
	return fmt.Sprintf(`{"terms_version":1,"web_search_clause":%s,"accepted":[%s],"may_accept":true}`, clause, accepted)
}

// One accepted row's JSON.
func testComputeTermsAccepted(clause string, version int64, memberId Id, acceptTime time.Time) string {
	return fmt.Sprintf(`{"clause":%q,"version":%d,"member_id":%q,"accept_time_ms":%d}`, clause, version, memberId.String(), acceptTime.UnixMilli())
}

// The answer reads whole: the compute terms' version, the clause published with its whole text, each acceptance with
// its member and its time in UTC, and the network's acceptance of an earlier clause read as accepted but not current;
// no clause published reads as none, and the network as accepting nothing current.
func TestComputeClientTermsReadWhoAndWhen(t *testing.T) {
	computeMember, searchMember := NewId(), NewId()
	computeTime := time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)
	searchTime := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	answer := testComputeTermsBody(`{"version":3,"text":"Searches run under Parallel's terms.\n\tNo authorization leaves URnetwork's tools."}`,
		testComputeTermsAccepted("compute", 1, computeMember, computeTime)+","+testComputeTermsAccepted("web_search", 2, searchMember, searchTime))
	host := newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/terms": func(request *http.Request, body []byte) (int, string) {
			if request.Header.Get("Authorization") != "Bearer "+testByJwt || len(body) != 0 {
				t.Errorf("the GET's authorization %q, body %q", request.Header.Get("Authorization"), body)
			}
			return http.StatusOK, answer
		},
	}))
	client := newTestComputeClient(t, host, nil)
	terms, err := client.Terms(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if terms.TermsVersion != 1 || !terms.MayAccept || terms.WebSearchClause == nil || terms.WebSearchClause.Version != 3 ||
		!strings.Contains(terms.WebSearchClause.Text, "\tNo authorization") {
		t.Fatalf("the terms: %+v", terms)
	}
	search := terms.AcceptedClause(ComputeTermsClauseWebSearch)
	compute := terms.AcceptedClause(ComputeTermsClauseCompute)
	if search == nil || search.Version != 2 || search.MemberId != searchMember || !search.AcceptTime.Equal(searchTime) || search.AcceptTime.Location() != time.UTC {
		t.Errorf("the web search acceptance: %+v", search)
	}
	if compute == nil || compute.MemberId != computeMember || !compute.AcceptTime.Equal(computeTime) {
		t.Errorf("the compute acceptance: %+v", compute)
	}
	if !terms.SearchAccepted || terms.SearchCurrent {
		t.Errorf("accepted %v, current %v, for version 2 under a published 3", terms.SearchAccepted, terms.SearchCurrent)
	}
	// no clause published, no acceptance
	host = newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/terms": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, testComputeTermsBody("null", "")
		},
	}))
	terms, err = newTestComputeClient(t, host, nil).Terms(t.Context())
	if err != nil || terms.WebSearchClause != nil || terms.SearchAccepted || terms.SearchCurrent || len(terms.Accepted) != 0 {
		t.Fatalf("an unpublished clause: %+v, %v", terms, err)
	}
}

// Searches read as open only where the service says so of a network that accepted the clause published now: an answer
// that doesn't say, one from before the field, reads as not open.
func TestComputeClientTermsReadWhetherSearchIsOpen(t *testing.T) {
	memberId, at := NewId(), time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	for label, test := range map[string]struct {
		clause   string
		accepted int64
		says     string
		open     bool
	}{
		"open":                  {clause: `{"version":3,"text":"The clause."}`, accepted: 3, says: `,"search_open":true`, open: true},
		"not open":              {clause: `{"version":3,"text":"The clause."}`, accepted: 3, says: `,"search_open":false`},
		"not said":              {clause: `{"version":3,"text":"The clause."}`, accepted: 3},
		"an older one accepted": {clause: `{"version":3,"text":"The clause."}`, accepted: 2, says: `,"search_open":true`},
		"none published":        {clause: "null", accepted: 3, says: `,"search_open":true`},
	} {
		answer := strings.TrimSuffix(testComputeTermsBody(test.clause, testComputeTermsAccepted("web_search", test.accepted, memberId, at)), "}") + test.says + "}"
		host := newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
			"GET /compute/terms": func(request *http.Request, body []byte) (int, string) { return http.StatusOK, answer },
		}))
		terms, err := newTestComputeClient(t, host, nil).Terms(t.Context())
		if err != nil || terms.SearchOpen != test.open {
			t.Errorf("%s: %+v, %v, want open %t", label, terms, err, test.open)
		}
	}
}

// An answer out of shape is refused whole, never taken in part: no version, a clause with no text, a clause text with
// an escape or past the settings' bound, a clause accepted twice, an acceptance naming no member or time.
func TestComputeClientTermsRefusesAnswersOutOfShape(t *testing.T) {
	memberId := NewId()
	at := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	row := testComputeTermsAccepted("web_search", 2, memberId, at)
	for label, answer := range map[string]string{
		"no version":        `{"web_search_clause":null,"accepted":[],"may_accept":true}`,
		"no may_accept":     `{"terms_version":1,"web_search_clause":null,"accepted":[]}`,
		"a clause, no text": testComputeTermsBody(`{"version":3}`, ""),
		"an escape":         testComputeTermsBody(`{"version":3,"text":"clear the screen \u001b[2J"}`, ""),
		"past the bound":    testComputeTermsBody(`{"version":3,"text":"`+strings.Repeat("a", 65)+`"}`, ""),
		"a clause twice":    testComputeTermsBody("null", row+","+row),
		"no member":         testComputeTermsBody("null", `{"clause":"web_search","version":2,"member_id":"00000000-0000-0000-0000-000000000000","accept_time_ms":1}`),
		"no time":           testComputeTermsBody("null", `{"clause":"web_search","version":2,"member_id":"`+memberId.String()+`"}`),
	} {
		host := newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
			"GET /compute/terms": func(request *http.Request, body []byte) (int, string) { return http.StatusOK, answer },
		}))
		host.api.settings.Compute.TermsTextMaxByteCount = 64
		if terms, err := newTestComputeClient(t, host, nil).Terms(t.Context()); !errors.Is(err, ErrSidecarApiReply) || terms != nil {
			t.Errorf("%s: %+v, %v", label, terms, err)
		}
	}
}

// AcceptTerms sends the clause and the version the person was shown, and reads the acceptance back; the server's
// refusals pass through as their codes, terms_changed for a stale version among them; a version no route takes is
// refused before anything is sent; an answer holding no acceptance of the version sent is refused.
func TestAcceptTermsSendsTheVersionShown(t *testing.T) {
	memberId := NewId()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var stateLock sync.Mutex
	bodies := []string{}
	status, answer := http.StatusOK, testComputeTermsBody(`{"version":3,"text":"The clause."}`, testComputeTermsAccepted("web_search", 3, memberId, at))
	host := newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"POST /compute/terms": func(request *http.Request, body []byte) (int, string) {
			stateLock.Lock()
			defer stateLock.Unlock()
			bodies = append(bodies, string(body))
			return status, answer
		},
	}))
	client := newTestComputeClient(t, host, nil)
	terms, err := client.AcceptTerms(t.Context(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if search := terms.AcceptedClause(ComputeTermsClauseWebSearch); search == nil || search.Version != 3 || search.MemberId != memberId || !terms.SearchCurrent {
		t.Errorf("the acceptance read back: %+v", terms)
	}
	if len(bodies) != 1 || bodies[0] != `{"clause":"web_search","version":3}` {
		t.Errorf("sent %v", bodies)
	}
	for _, code := range []string{ComputeRefusalTermsChanged, ComputeRefusalTermsUnpublished, ComputeRefusalRoleRequired} {
		status, answer = http.StatusConflict, fmt.Sprintf(`{"code":%q}`, code)
		if code == ComputeRefusalRoleRequired {
			status = http.StatusForbidden
		}
		if _, err := client.AcceptTerms(t.Context(), 2); ComputeRefusalCodeOf(err) != code {
			t.Errorf("a %s refusal read %v", code, err)
		}
	}
	sent := len(bodies)
	if _, err := client.AcceptTerms(t.Context(), 0); !errors.Is(err, ErrSidecarApiArgs) || len(bodies) != sent {
		t.Errorf("version 0: %v, %d sent", err, len(bodies)-sent)
	}
	status, answer = http.StatusOK, testComputeTermsBody(`{"version":3,"text":"The clause."}`, "")
	if _, err := client.AcceptTerms(t.Context(), 3); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("an answer with no acceptance: %v", err)
	}
}
