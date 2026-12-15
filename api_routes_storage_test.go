//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

// POST /sidecar/hint's client (D-PROTO-24): the body api takes, its per-item answers, a 429's retry_after_ms, and the
// items refused before any request. Builds where the storage service does, as the route's client does.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

func TestSidecarHintPostsTheItemsAndReadsEachResult(t *testing.T) {
	transport := answerWith(http.StatusOK, `{"results":[{"status":200},{"status":403}]}`)
	api := newTestSidecarApi(t, transport)
	repoId := NewId()
	items := []*SidecarHintItem{
		NewSidecarHintItem(NewId(), repoId, 7),
		NewSidecarHintItem(NewId(), repoId, 18446744073709551615),
	}
	results, err := api.SidecarHint(context.Background(), items)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Status != 200 || results[1].Status != 403 {
		t.Fatalf("results %+v %+v", results[0], results[1])
	}
	request, body := transport.onlyRequest(t)
	if request.Method != "POST" || request.URL.String() != validSidecarSettings().ApiUrl+"/sidecar/hint" {
		t.Errorf("request %s %s", request.Method, request.URL)
	}
	if request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("authorization %q", request.Header.Get("Authorization"))
	}
	var sent struct {
		Hints []map[string]any `json:"hints"`
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Hints) != 2 {
		t.Fatalf("%d hints sent", len(sent.Hints))
	}
	first := sent.Hints[0]
	if first["topic"] != "evs:"+repoId.String() || first["version"] != "7" || first["kind"] != "EVS_HEAD_CHANGED" ||
		first["sidecar_id"] != items[0].SidecarId.String() || len(first) != 4 {
		t.Errorf("first hint %v", first)
	}
	if sent.Hints[1]["version"] != "18446744073709551615" {
		t.Errorf("second version %v", sent.Hints[1]["version"])
	}
	if len(repoId.String()) != 36 {
		t.Errorf("the topic's id is %d characters", len(repoId.String()))
	}
}

func TestSidecarHintRateLimitCarriesRetryAfter(t *testing.T) {
	api := newTestSidecarApi(t, answerWith(http.StatusTooManyRequests, `{"retry_after_ms":1500}`))
	_, err := api.SidecarHint(context.Background(), []*SidecarHintItem{NewSidecarHintItem(NewId(), NewId(), 1)})
	var apiErr *SidecarApiError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfterMs != 1500 {
		t.Fatalf("err %v", err)
	}
}

func TestSidecarHintRefusesItemsBeforeAnyRequest(t *testing.T) {
	repoId := NewId()
	good := func() *SidecarHintItem { return NewSidecarHintItem(NewId(), repoId, 3) }
	tooMany := make([]*SidecarHintItem, SidecarHintMaxItemCount+1)
	for i := range tooMany {
		tooMany[i] = good()
	}
	bad := map[string][]*SidecarHintItem{
		"none":     {},
		"too many": tooMany,
	}
	for name, change := range map[string]func(item *SidecarHintItem){
		"no sidecar":      func(item *SidecarHintItem) { item.SidecarId = Id{} },
		"core topic":      func(item *SidecarHintItem) { item.Topic = PushTopicCore },
		"gkm topic":       func(item *SidecarHintItem) { item.Topic = PushTopicGkm },
		"hex repo id":     func(item *SidecarHintItem) { item.Topic = "evs:" + EvsKeyId(repoId) },
		"leading zero":    func(item *SidecarHintItem) { item.Version = "07" },
		"zero version":    func(item *SidecarHintItem) { item.Version = "0" },
		"signed version":  func(item *SidecarHintItem) { item.Version = "+7" },
		"past uint64":     func(item *SidecarHintItem) { item.Version = "18446744073709551616" },
		"another kind":    func(item *SidecarHintItem) { item.Kind = "EVS_RESYNC" },
		"no kind":         func(item *SidecarHintItem) { item.Kind = "" },
		"zero repo":       func(item *SidecarHintItem) { item.Topic = "evs:" + (Id{}).String() },
		"upper case repo": func(item *SidecarHintItem) { item.Topic = "evs:" + upperAscii(repoId.String()) },
	} {
		item := good()
		change(item)
		bad[name] = []*SidecarHintItem{good(), item}
	}
	for name, items := range bad {
		transport := answerWith(http.StatusOK, `{"results":[]}`)
		_, err := newTestSidecarApi(t, transport).SidecarHint(context.Background(), items)
		if !errors.Is(err, ErrSidecarApiArgs) {
			t.Errorf("%s: %v", name, err)
		}
		if transport.requestCount() != 0 {
			t.Errorf("%s: sent", name)
		}
	}
}

func TestSidecarHintRefusesAnAnswerOfAnotherShape(t *testing.T) {
	for _, body := range []string{`{"results":[]}`, `{"results":[{"status":200},{"status":200}]}`, `{"results":[null]}`, `{"results":[{"status":0}]}`, `{}`} {
		_, err := newTestSidecarApi(t, answerWith(http.StatusOK, body)).SidecarHint(context.Background(), []*SidecarHintItem{NewSidecarHintItem(NewId(), NewId(), 1)})
		if !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func upperAscii(text string) string {
	out := []byte(text)
	for i, c := range out {
		if 'a' <= c && c <= 'f' {
			out[i] = c - 'a' + 'A'
		}
	}
	return string(out)
}
