//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Retention has a closed grammar. An unreadable setting, no confirmed
// person or a changed member cannot grant longer retention.
func TestInferCacheLongerSetting(t *testing.T) {
	for text, want := range map[string]string{
		`{"version":1}`: HarnessCacheLongerAuto,
		`{"version":1,"harness":{"cache_longer":"off"}}`:                HarnessCacheLongerOff,
		`{"version":1,"harness":{"cache_longer":"auto","unrelated":1}}`: HarnessCacheLongerAuto,
		`{"version":1,"harness":{"cache_longer":"always"}}`:             HarnessCacheLongerOff,
		`{"version":1,"harness":false}`:                                 HarnessCacheLongerOff,
	} {
		data := []byte(text)
		object, err := parseHarnessConfig(data, DefaultModelsKeySettings())
		if err != nil {
			t.Fatal(err)
		}
		if got := harnessCacheLongerMode(&MemberHarnessConfigRead{data: data, object: object, Source: MemberHarnessConfigSourceFile}); got != want {
			t.Fatalf("%s got %s", text, got)
		}
	}
	if harnessCacheLongerMode(&MemberHarnessConfigRead{Source: MemberHarnessConfigSourceUnreadable}) != HarnessCacheLongerOff {
		t.Fatal("unreadable setting extended")
	}
	if (*Sidecar)(nil).SetHarnessCacheLonger(t.Context(), HarnessCacheLongerAuto, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, HarnessAncestor: true}) == nil {
		t.Fatal("accepted agent setting")
	}
}

// The second call after a profitable gap buys only the head. A later
// change to Off wins over those same observations. No marker is written
// before the salt and retries build byte-identical request bodies. Responses
// tells nobody which writes were the longer ones, so its longer lifetime is
// bought only where it costs no more (§50.9).
func TestInferCacheLongerHead(t *testing.T) {
	for _, test := range []struct {
		api   InferApiForm
		price int64
		buys  bool
	}{
		{api: InferApiMessages, price: 200, buys: true},
		{api: InferApiResponses, price: 125, buys: true},
		{api: InferApiResponses, price: 126, buys: false},
		{api: InferApiResponses, price: 200, buys: false},
	} {
		api := test.api
		clock := newHarnessTestClock()
		table := newInferCacheFanout(nil, clock)
		mode := HarnessCacheLongerAuto
		setting := func(context.Context) string { return mode }
		run := NewId()
		request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleSystem, "head"), testCacheFormText(InferRoleUser, "first")}, affinity: &InferAffinity{RunId: run}}
		args := testCacheFormArgs(request)
		call := args.Call
		call.Entry.Kind = InferCatalogKindDirect
		remote := call.Entry.Remote
		remote.InputNanoUsdPerMillion = 100
		remote.CachedInputNanoUsdPerMillion = 10
		remote.Cache.MinPrefixTokens = 0
		ttl, longer := time.Hour, `"ttl":"1h"`
		if api == InferApiResponses {
			ttl, longer = 12*time.Hour, `"ttl":"12h"`
		}
		remote.Cache.Lifetimes = append(remote.Cache.Lifetimes, &InferRemoteCacheLifetime{Seconds: int64(ttl / time.Second), WriteNanoUsdPerMillion: test.price})
		form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings()}
		for _, pays := range []bool{false, true, false} {
			expect := pays && test.buys
			call.cacheRetention = table.retention(call, api, setting, t.Context())
			body := testCacheFormBody(t, form, args)
			if count := strings.Count(body, longer); count > 1 || (count == 1) != expect {
				t.Fatalf("marker selection (%s, a longer write at %d) got %s", api, test.price, body)
			}
			clock.Advance(10 * time.Minute)
			if pays {
				mode = HarnessCacheLongerOff
			}
		}
	}
}

// Over a long enough observation window a single extended write can
// avoid more than one rewrite, even when one reuse alone would not pay.
func TestInferCacheLongerSeveralMisses(t *testing.T) {
	quote := inferCacheQuote{short: 30 * time.Minute, long: 12 * time.Hour, write: 125, extended: 250, read: 10}
	gaps := []time.Duration{time.Hour, time.Hour}
	if quote.extend(quote.estimate(gaps[:1], nil, inferCacheFrequency{})) || !quote.extend(quote.estimate(gaps, nil, inferCacheFrequency{})) {
		t.Fatal("did not charge each avoided miss")
	}
}
