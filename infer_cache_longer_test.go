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
// before the salt and retries build byte-identical request bodies.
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
			call.cacheRetention = table.retention(call, setting, t.Context())
			body := testCacheFormBody(t, form, args)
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

// Over a long enough observation window a single extended write can
// avoid more than one rewrite, even when one reuse alone would not pay.
func TestInferCacheLongerSeveralMisses(t *testing.T) {
	quote := inferCacheQuote{short: 30 * time.Minute, long: 12 * time.Hour, write: 125, extended: 250, read: 10}
	gaps := []time.Duration{time.Hour, time.Hour}
	if quote.extend(quote.estimate(gaps[:1], nil, inferCacheFrequency{})) || !quote.extend(quote.estimate(gaps, nil, inferCacheFrequency{})) {
		t.Fatal("did not charge each avoided miss")
	}
}

// End to end through the guarded daemon path and the signed member
// config. Unknown fields, including unrelated nested values, survive.
func TestInferCacheLongerDaemon(t *testing.T) {
	var set *DaemonMethod
	for _, method := range DaemonInferMethods(nil) {
		if method.Name == DaemonMethodModelsSet {
			set = method
		}
	}
	if set == nil || !set.Confirm || !set.Network {
		t.Fatal("missing network or confirmation guard")
	}
	world := newTestMemberConfigWorld(t)
	core := &Sidecar{}
	registration := newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
		return &sidecarModels{sidecar: core, settings: world.settings, infer: world.infer, store: world.store}, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))
	world.vault.put(world.phone, []byte(`{"version":1,"harness":{"other":"keep"}}`))
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: []byte(`{"network":"lab","cache_longer":"off"}`), Network: "lab", NetworkId: NewId(), Sidecar: core}
	if _, err := set.Handler(t.Context(), call); err == nil {
		t.Fatal("unconfirmed write accepted")
	}
	call.Confirmed = true
	if _, err := set.Handler(t.Context(), call); err == nil {
		t.Fatal("missing peer id accepted")
	}
	off := HarnessCacheLongerOff
	after, err := core.InferSetModels(t.Context(), &InferModelsChange{CacheLonger: &off})
	if err != nil || after.CacheLonger != off || after.CacheLongerLine != HarnessCacheLongerLine {
		t.Fatalf("confirmed app choice %v %v", after, err)
	}
	if got := core.HarnessCacheLonger(t.Context()); got != HarnessCacheLongerOff {
		t.Fatal("setting did not stick")
	}
	config, err := world.store.Read(t.Context())
	if err != nil || !strings.Contains(string(config.Bytes()), `"other":"keep"`) {
		t.Fatal("lost unrelated setting")
	}
	auto := HarnessCacheLongerAuto
	other := true
	if _, err := core.InferSetModels(t.Context(), &InferModelsChange{CacheLonger: &auto, TeeOnly: &other}); err == nil {
		t.Fatal("accepted another change with one confirmation")
	}
}
