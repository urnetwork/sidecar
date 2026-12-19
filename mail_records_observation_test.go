//go:build !js && !sidecar_http && !ios_extension

// Check the enrolled wire projection, including a brief failure and a
// recovery on the same visible record.
package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A legacy client ignores the optional field. A current caller interleaves
// the actual repair and both checks without treating either as an approval.
func TestMailRecordsBriefFailureHistory(t *testing.T) {
	now := testApiClock().UnixMilli()
	const source = `{"domains":[{"domain":"acct.root.example","kind":"label","prompt":"hidden","checked":%d,
		"records":[{"owner":"acct.root.example.","type":"MX","state":"ok"}],
		"history":[{"owner":"acct.root.example.","type":"MX","action":"repair","time":%d}],
		"observations":[{"owner":"acct.root.example.","type":"MX","action":"check.ok","time":%d},
			{"owner":"acct.root.example.","type":"MX","action":"check.wrong","time":%d}]}],"fixes":[]}`
	body := fmt.Sprintf(source, now, now-1, now, now-2)
	var legacy struct {
		Domains []struct {
			History []*MailRecordChange `json:"history"`
		} `json:"domains"`
	}
	if err := json.Unmarshal([]byte(body), &legacy); err != nil || len(legacy.Domains) != 1 ||
		len(legacy.Domains[0].History) != 1 || legacy.Domains[0].History[0].Action != "repair" {
		t.Fatal("legacy repair attribution changed", err)
	}
	api := newTestSidecarApi(t, answerWith(http.StatusOK, body))
	result, err := api.GetMailRecords(t.Context(), false)
	if err != nil || len(result.Domains) != 1 || result.Preview != "" || len(result.Fixes) != 0 {
		t.Fatal("ordinary history read failed", err)
	}
	history := result.Domains[0].History
	if len(history) != 3 || history[0].Action != "check.ok" || history[1].Action != "repair" || history[2].Action != "check.wrong" {
		t.Fatal("check history missing or out of order", history)
	}
}

// A valid DNS owner and an allowed action are jointly required. Malformed
// observations invalidate the complete response on reads and repair routes.
func TestMailRecordsObservationBoundary(t *testing.T) {
	now := testApiClock().UnixMilli()
	cutoff := testApiClock().UTC().AddDate(0, 0, -30).UnixMilli()
	const row = `{"owner":"_dmarc.site.example.","type":"TXT","state":"wrong"}`
	event := func(action string, at int64) string {
		return fmt.Sprintf(`{"owner":"_dmarc.site.example.","type":"TXT","action":"%s","time":%d}`, action, at)
	}
	change := event("check.dmarc_weakened", cutoff)
	body := fmt.Sprintf(`{"domains":[{"domain":"site.example","kind":"custom","prompt":"hidden","checked":%d,"records":[%s],"observations":[%s]}],"fixes":[]}`, now, row, change)
	api := newTestSidecarApi(t, answerWith(http.StatusOK, body))
	reply, err := api.CheckMailRecords(t.Context())
	if err != nil || len(reply.Domains[0].History) != 1 || reply.Domains[0].History[0].Time != cutoff {
		t.Fatal("lost exact-cutoff observation", err)
	}
	replace := func(before, after string) string { return strings.Replace(body, before, after, 1) }
	var tooMany []string
	for i := 0; i < 33; i++ {
		tooMany = append(tooMany, event([]string{"check.ok", "check.wrong"}[i%2], now-int64(i)))
	}
	for i, bad := range []string{
		replace(row, row+","+row), replace(row, "null"), replace(change, "null"),
		replace(change, event("check.wrong", cutoff-1)), replace(change, event("check.ok", now+1)),
		replace(change, event("check.bogus", 0)), replace(change, event("repair", now)),
		replace(change, event("manage.reject", now)), replace(change, event("check.provider_secret", now)),
		replace(change, change+","+event("check.wrong", cutoff)),
		replace(change, change+","+event("check.ok", now)),
		replace(change, event("check.ok", now)+","+event("check.ok", cutoff)),
		replace(change, strings.Join(tooMany, ",")),
		replace("observations", "history"), replace("hidden", "ask_admin"), replace("custom", "label"),
		replace(`"kind"`, `"departed":1,"kind"`),
		strings.ReplaceAll(body, "TXT", "CNAME"), strings.ReplaceAll(body, "_dmarc.", "elsewhere."),
		replace(row, strings.Replace(row, "TXT", "MX", 1)),
	} {
		api := newTestSidecarApi(t, answerWith(http.StatusOK, bad))
		if got, err := api.RepairMailRecords(t.Context()); !errors.Is(err, ErrSidecarApiReply) || got != nil {
			t.Fatalf("accepted malformed observation %d: %v", i, err)
		}
	}
}
