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

// The second call after a profitable gap buys only the head on Messages,
// whose usage counts an hour's writes apart. Responses gives one count of
// all its writes, so nothing would tell the broker which cost more, and a
// head there never takes the dearer lifetime. A later change to Off wins
// over those same observations. No marker is written before the salt and
// retries build byte-identical request bodies.
func TestInferCacheLongerHead(t *testing.T) {
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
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
		remote.Cache.Lifetimes = append(remote.Cache.Lifetimes, &InferRemoteCacheLifetime{Seconds: int64(ttl / time.Second), WriteNanoUsdPerMillion: 200})
		form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings()}
		for _, expect := range []bool{false, true, false} {
			call.cacheRetention = table.retention(call, api, setting, t.Context())
			body := testCacheFormBody(t, form, args)
			expect = expect && api == InferApiMessages
			if count := strings.Count(body, longer); count > 1 || (count == 1) != expect {
				t.Fatalf("marker selection (%s) got %s", api, body)
			}
			clock.Advance(10 * time.Minute)
			if expect {
				mode = HarnessCacheLongerOff
			}
		}
	}
}

// A longer lifetime that costs no more than the shorter one is taken on
// every form: there is no dearer write to count apart. A model before
// GPT-5.6 keeps an entry for 24 hours this way, and a router with no path
// of its own for a model reads its kind's form.
func TestInferCacheLongerFreeLifetimeOnEveryForm(t *testing.T) {
	setting := func(context.Context) string { return HarnessCacheLongerAuto }
	for _, test := range []struct {
		api   InferApiForm
		write int64
		want  time.Duration
	}{
		{api: InferApiMessages, want: 24 * time.Hour},
		{api: InferApiResponses, want: 24 * time.Hour},
		{api: InferApiChatCompletions, want: 24 * time.Hour},
		{api: InferApiMessages, write: 150, want: 24 * time.Hour},
		{api: InferApiResponses, write: 150},
		{api: InferApiChatCompletions, write: 150},
	} {
		clock := newHarnessTestClock()
		table := newInferCacheFanout(nil, clock)
		request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleSystem, "head"), testCacheFormText(InferRoleUser, "first")}, affinity: &InferAffinity{RunId: NewId()}}
		call := testCacheFormArgs(request).Call
		call.Entry.Kind = InferCatalogKindDirect
		remote := call.Entry.Remote
		remote.CachedInputNanoUsdPerMillion = 10
		remote.Cache.Lifetimes = []*InferRemoteCacheLifetime{{Seconds: 300}, {Seconds: 24 * 60 * 60, WriteNanoUsdPerMillion: test.write}}
		var got time.Duration
		for range 2 {
			got = table.retention(call, test.api, setting, t.Context())
			clock.Advance(10 * time.Minute)
		}
		if got != test.want {
			t.Errorf("%s at a write price of %d keeps the head for %s, want %s", test.api, test.write, got, test.want)
		}
	}
	if form := (*inferRemotePaths)(nil).apiForm(&InferCatalogEntry{Kind: InferCatalogKindDirect}); form != InferApiChatCompletions || form.countsWritesByLifetime() {
		t.Errorf("a direct model with no path of its own speaks %s", form)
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
