package dnsservice_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/dnsservice"
)

// Keeps what a block was told of the shared mail names, or refuses it.
type testMailSharedStore struct {
	stateLock sync.Mutex
	reports   []string
	err       error
}

func (self *testMailSharedStore) PutMailShared(ctx context.Context, root string, source string, fault bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return self.err
	}
	word := "ok"
	if fault {
		word = "fault"
	}
	self.reports = append(self.reports, root+" "+source+" "+word)
	return nil
}

// Each monitor reports the shared mail names under its own source alone, whatever the write gate says; a body with no
// verdict is refused, and a store that is missing or fails answers 503, so the monitor reports again.
func TestDnsApiMailSharedReports(t *testing.T) {
	store := &testMailSharedStore{}
	api := newTestApi(t, func(deps *dnsservice.DnsApiDeps) { deps.MailShared = store })
	report := func(class dnsservice.DnsCallerClass, body string) int {
		return api.serve(api.request(http.MethodPost, dnsservice.DnsMailSharedReportPath, class, body)).Code
	}
	for _, test := range []struct {
		name  string
		class dnsservice.DnsCallerClass
		body  string
		code  int
	}{
		{name: "the site's fault", class: dnsservice.DnsCallerMonitor, body: `{"source":"site","fault":true}`, code: http.StatusNoContent},
		{name: "the outside's fault", class: dnsservice.DnsCallerMonitorOutside, body: `{"source":"outside","fault":true}`, code: http.StatusNoContent},
		{name: "the site's repair", class: dnsservice.DnsCallerMonitor, body: `{"root":"` + edgeTestRoot + `","source":"site","fault":false}`, code: http.StatusNoContent},
		{name: "the site as outside", class: dnsservice.DnsCallerMonitor, body: `{"source":"outside","fault":true}`, code: http.StatusBadRequest},
		{name: "the outside as site", class: dnsservice.DnsCallerMonitorOutside, body: `{"source":"site","fault":true}`, code: http.StatusBadRequest},
		{name: "no verdict", class: dnsservice.DnsCallerMonitor, body: `{"source":"site"}`, code: http.StatusBadRequest},
		{name: "another root", class: dnsservice.DnsCallerMonitor, body: `{"root":"other.example.","source":"site","fault":true}`, code: http.StatusBadRequest},
		{name: "another caller", class: dnsservice.DnsCallerCerts, body: `{"source":"site","fault":true}`, code: http.StatusForbidden},
	} {
		if code := report(test.class, test.body); code != test.code {
			t.Errorf("%s: status %d, want %d", test.name, code, test.code)
		}
	}
	if err := api.host.Gates.Set("sidecar:\n  dns: {enabled: true, writes: false}\n"); err != nil {
		t.Fatal(err)
	}
	if code := report(dnsservice.DnsCallerMonitor, `{"source":"site","fault":true}`); code != http.StatusNoContent {
		t.Errorf("a report with writes off: status %d", code)
	}
	want := []string{edgeTestRoot + " site fault", edgeTestRoot + " outside fault", edgeTestRoot + " site ok", edgeTestRoot + " site fault"}
	if !slices.Equal(store.reports, want) {
		t.Errorf("the store kept %v, want %v", store.reports, want)
	}
	store.err = errors.New("the store is down")
	if code := report(dnsservice.DnsCallerMonitor, `{"source":"site","fault":true}`); code != http.StatusServiceUnavailable {
		t.Errorf("a store that fails: status %d", code)
	}
	bare := newTestApi(t, nil)
	reply := bare.serve(bare.request(http.MethodPost, dnsservice.DnsMailSharedReportPath, dnsservice.DnsCallerMonitor, `{"source":"site","fault":true}`))
	if reply.Code != http.StatusServiceUnavailable {
		t.Errorf("a block with no store: status %d", reply.Code)
	}
}
