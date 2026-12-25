//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An act's signed command, read back as the network and the body it was made for (compute_act_command.go).

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Each act's command reads back as the network and the body a device sends its route. A body that names no network,
// another key, a number, an act no route sells or a space the writer leaves out is refused, so the page a person allows
// it on shows all that is done.
func TestComputeActCommandNamesItsNetworkAndAct(t *testing.T) {
	networkId, lotId := NewId(), NewId()
	review := &ComputeTierReview{NetworkId: networkId, NetworkPlan: "community", Tier: ComputeTierPro, MonthNanoUsd: 29_990_000_000}
	for _, c := range []struct {
		made func() (*AdminCommand, error)
		path string
		body string
		tier ComputeTier
	}{
		{made: func() (*AdminCommand, error) { return ComputeCreditsCommand(networkId, 35) }, path: "/compute/checkout", body: `{"credits":35}`},
		{made: func() (*AdminCommand, error) { return ComputeTierCommand(review) }, path: "/compute/checkout", body: `{"tier":2}`, tier: ComputeTierPro},
		{made: func() (*AdminCommand, error) { return ComputeInvoiceCommand(networkId, ComputeInvoiceAssets()[0], 5) }, path: "/compute/credits/crypto",
			body: `{"asset":"` + ComputeInvoiceAssets()[0] + `","quantity":5}`},
		{made: func() (*AdminCommand, error) { return ComputeRefundCommand(networkId, lotId) }, path: "/compute/refund", body: `{"lot_id":"` + lotId.String() + `"}`},
		{made: func() (*AdminCommand, error) { return ComputeAcceptTermsCommand(networkId, 3) }, path: "/compute/terms", body: `{"clause":"web_search","version":3}`},
	} {
		command, err := c.made()
		if err != nil {
			t.Fatal(err)
		}
		act, err := ParseComputeActCommand(command.Path, command.Body)
		if err != nil || command.Method != "POST" || command.Path != c.path || act.NetworkId != networkId || string(act.Body) != c.body || act.Tier != c.tier {
			t.Errorf("%s %s of %s: %+v, %v", command.Method, command.Path, command.Body, act, err)
		}
		if _, err := act.OpenRedemption("any.CODE2026"); !errors.Is(err, ErrComputeActCommand) {
			t.Errorf("%s opened as a redemption: %v", command.Path, err)
		}
	}
	id := networkId.String()
	for _, c := range []struct{ path, body string }{
		{path: "/compute/checkout", body: ``}, {path: "/compute/checkout", body: `null`}, {path: "/compute/checkout", body: `{"credits":"35"}`},
		{path: "/compute/checkout", body: `{"network":"` + id + `"}`}, {path: "/compute/checkout", body: `{"credits":35,"network":"` + id + `"}`},
		{path: "/compute/checkout", body: `{"credits":"12","network":"` + id + `"}`}, {path: "/compute/checkout", body: `{"credits":"035","network":"` + id + `"}`},
		{path: "/compute/checkout", body: `{"credits":"35", "network":"` + id + `"}`}, {path: "/compute/checkout", body: `{"network":"` + id + `","tier":"pro"}`},
		{path: "/compute/checkout", body: `{"credits":"35","month_nano_usd":"1","network":"` + id + `","network_plan":"community","tier":"pro"}`},
		{path: "/compute/checkout", body: `{"auto_renew":"monthly","credits":"35","network":"` + id + `"}`},
		{path: "/compute/credits/crypto", body: `{"asset":"synthetic","network":"` + id + `","quantity":"5"}`},
		{path: "/compute/refund", body: `{"lot_id":"` + (Id{}).String() + `","network":"` + id + `"}`}, {path: "/compute/refund", body: `{"credits":"35","network":"` + id + `"}`},
		{path: "/compute/promo/redeem", body: `{"code":"SYNTHETIC2026","network":"` + id + `"}`}, {path: "/compute/promo/redeem", body: `{"code_commitment":"AAAA","network":"` + id + `"}`},
		{path: "/compute/terms", body: `{"clause":"compute","network":"` + id + `","version":"3"}`}, {path: "/compute/terms", body: `{"clause":"web_search","network":"` + id + `","version":"0"}`},
		{path: "/compute/terms", body: `{"clause":"web_search","network":"` + id + `"}`},
		{path: "/compute/spend", body: `{"credits":"35","network":"` + id + `"}`},
	} {
		if act, err := ParseComputeActCommand(c.path, []byte(c.body)); !errors.Is(err, ErrComputeActCommand) {
			t.Errorf("%s %s was read as %+v: %v", c.path, c.body, act, err)
		}
	}
	for _, refused := range []func() (*AdminCommand, error){
		func() (*AdminCommand, error) { return ComputeCreditsCommand(networkId, 12) },
		func() (*AdminCommand, error) { return ComputeCreditsCommand(Id{}, 35) },
		func() (*AdminCommand, error) { return ComputeRefundCommand(networkId, Id{}) },
		func() (*AdminCommand, error) { return ComputeTierCommand(nil) },
		func() (*AdminCommand, error) {
			return ComputeTierCommand(&ComputeTierReview{NetworkId: networkId, NetworkPlan: "community", Tier: ComputeTierPro})
		},
	} {
		if command, err := refused(); err == nil {
			t.Errorf("an act api refuses became the command %s", command.Body)
		}
	}
}

// A tier's command is the change its person confirmed and no other: another price, plan, tier, network or running period
// is a different command.
func TestComputeTierCommandHoldsTheReviewedChange(t *testing.T) {
	review := ComputeTierReview{NetworkId: NewId(), NetworkPlan: "network_pro", Tier: ComputeTierUltra, MonthNanoUsd: 99_990_000_000,
		Current: ComputePeriod{Tier: "mini", State: "active", Market: "stripe", EndMs: 1_800_000_000_000}}
	command, err := ComputeTierCommand(&review)
	if err != nil || !ComputeTierCommandReviewed(command.Body, &review) {
		t.Fatalf("the review's own command: %v", err)
	}
	if act, err := ParseComputeActCommand(command.Path, command.Body); err != nil || act.Tier != ComputeTierUltra {
		t.Fatalf("%s reads as %+v: %v", command.Body, act, err)
	}
	for name, change := range map[string]func(review *ComputeTierReview){
		"network": func(review *ComputeTierReview) { review.NetworkId = NewId() },
		"plan":    func(review *ComputeTierReview) { review.NetworkPlan = "community" },
		"tier":    func(review *ComputeTierReview) { review.Tier = ComputeTierPro },
		"price":   func(review *ComputeTierReview) { review.MonthNanoUsd += 1 },
		"period":  func(review *ComputeTierReview) { review.Current.EndMs += 1 },
		"state":   func(review *ComputeTierReview) { review.Current.State = "past_due" },
		"none":    func(review *ComputeTierReview) { review.Current = ComputePeriod{} },
	} {
		other := review
		change(&other)
		if ComputeTierCommandReviewed(command.Body, &other) {
			t.Errorf("another %s passed for the one confirmed", name)
		}
	}
	if ComputeTierCommandReviewed(command.Body, nil) {
		t.Error("a tier no longer sold passed")
	}
}

// A redemption's command, which rides in the browser's URL, holds nothing of its code: two commands of one code differ,
// and only the code and nonce it was written from open it.
func TestComputeRedeemCommandCommitsToItsCode(t *testing.T) {
	const code = "SYNTHETIC2026"
	networkId := NewId()
	first, opening, err := ComputeRedeemCommand(networkId, code, bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	second, otherOpening, err := ComputeRedeemCommand(networkId, code, bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(first.Body, []byte(code)) || bytes.Equal(first.Body, second.Body) {
		t.Errorf("the commands tell their code: %s, %s", first.Body, second.Body)
	}
	act, err := ParseComputeActCommand(first.Path, first.Body)
	if err != nil || act.Body != nil || act.NetworkId != networkId {
		t.Fatalf("%s reads as %+v: %v", first.Body, act, err)
	}
	if body, err := act.OpenRedemption(opening); err != nil || string(body) != `{"code":"`+code+`"}` {
		t.Errorf("the opening gives %s: %v", body, err)
	}
	for _, refused := range []string{"", code, otherOpening, strings.Replace(opening, code, "SYNTHETIC2027", 1), strings.ToLower(opening), opening + "0", "." + code} {
		if body, err := act.OpenRedemption(refused); !errors.Is(err, ErrComputeActCommand) {
			t.Errorf("%q opened the command: %s, %v", refused, body, err)
		}
	}
	for _, c := range []struct {
		code   string
		random *bytes.Reader
	}{{code: "short", random: bytes.NewReader(make([]byte, 32))}, {code: code, random: bytes.NewReader(make([]byte, 31))}} {
		if command, _, err := ComputeRedeemCommand(networkId, c.code, c.random); err == nil {
			t.Errorf("%q became the command %s", c.code, command.Body)
		}
	}
}

// What api answered the person's own sign-in is held to the checks of an answer the device fetched.
func TestComputeActAnswersAreChecked(t *testing.T) {
	lotId := NewId()
	if refund, err := ReadComputeRefund([]byte(`{"lot_id":"`+lotId.String()+`","refunded_nano_usd":7}`), lotId); err != nil || refund.RefundedNanoUsd != 7 {
		t.Errorf("a refund: %+v, %v", refund, err)
	}
	if redemption, err := ReadComputeRedemption([]byte(`{"lot_id":"` + lotId.String() + `","credit_nano_usd":5,"expire_time_ms":1}`)); err != nil || redemption.LotId != lotId {
		t.Errorf("a redemption: %+v, %v", redemption, err)
	}
	if checkout, err := ReadComputeCheckout([]byte(`{"changed":true}`), ComputeTierPro); err != nil || !checkout.Changed {
		t.Errorf("a tier changed in place: %+v, %v", checkout, err)
	}
	for name, read := range map[string]func() error{
		"another lot's refund": func() error {
			_, err := ReadComputeRefund([]byte(`{"lot_id":"`+NewId().String()+`","refunded_nano_usd":7}`), lotId)
			return err
		},
		"a torn refund":        func() error { _, err := ReadComputeRefund([]byte(`{`), lotId); return err },
		"a redemption of none": func() error { _, err := ReadComputeRedemption([]byte(`{}`)); return err },
		"credits changed":      func() error { _, err := ReadComputeCheckout([]byte(`{"changed":true}`), 0); return err },
		"a strange url": func() error {
			_, err := ReadComputeCheckout([]byte(`{"url":"https://checkout.example/c/test","expire_time_ms":1}`), 0)
			return err
		},
	} {
		if err := read(); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
