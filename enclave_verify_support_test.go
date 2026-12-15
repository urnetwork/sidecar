//go:build !ios_extension && !sidecar_http && !js

// The enclave verifier's support log codes (DESIGN-COMPUTE §28.7; QD-1644; ENC-M14-07): enclave.evidence_verified,
// evidence_refused with the check that refused, and evidence_unattested, typed fields alone; and its canary driver,
// which drives every outcome with content-like text and ids in each input the verifier takes.

package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func init() {
	registerSupportLogCanaryDriver("enclave", testEnclaveVerifySupportLogCanary)
}

// Every outcome of Verify into log, canaries in each input: a provider and an approval named by canary text, an
// approved enclave of a canary id, B naming a canary image version where the format takes one, canary bytes as the
// evidence, a pass and Cathedral's answer.
func testEnclaveVerifySupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	world := newTestEnclaveVerifyWorld(t, ComputePolicyCpuTdx)
	world.verifier.supportLog = log
	good := world.evidence(world.nonce, world.bootstrap, world.keys, nil)
	verify := func(args *EnclaveVerifyArgs) {
		t.Helper()
		if verified, err := world.verifier.Verify(context.Background(), args); verified != nil || err == nil {
			t.Fatalf("a canary input passed: %v", err)
		}
	}
	for _, canary := range testSupportLogCanaryStrings {
		args := world.args(good)
		args.Provider = canary
		verify(args)
		args = world.args(good)
		args.Approved.Provider, args.Provider = canary, canary
		verify(args)
		args = world.args(good)
		args.Answer.Evidence = []byte(canary)
		verify(args)
		_, bootstrapArgs := testEnclaveBootstrap(t)
		bootstrapArgs.ImageVersion = canary
		if bootstrap, err := NewEnclaveBootstrap(bootstrapArgs, DefaultEnclaveFormatSettings()); err == nil {
			args = world.args(good)
			args.Bootstrap = bootstrap
			verify(args)
		}
	}
	for _, id := range testSupportLogCanaryIds {
		args := world.args(good)
		args.Approved.EnclaveId = id
		verify(args)
	}
	args := world.args(good)
	args.Approved.Provider, args.Provider = EnclaveProviderCathedral, EnclaveProviderCathedral
	verify(args)
	if _, err := world.verifier.Verify(context.Background(), world.args(good)); err != nil {
		t.Fatalf("the positive control: %v", err)
	}
}

// A pass, a refusal at each of three checks and Cathedral's answer each write their code; a refusal names its check
// alone, and no event carries a field its code does not declare.
func TestEnclaveVerifySupportLog(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	world := newTestEnclaveVerifyWorld(t, ComputePolicyCpuSnp)
	world.verifier.supportLog = log
	good := world.evidence(world.nonce, world.bootstrap, world.keys, nil)
	refusals := []*EnclaveVerifyArgs{}
	for _, edit := range []func(args *EnclaveVerifyArgs){
		func(args *EnclaveVerifyArgs) { args.Provider = "othertee" },
		func(args *EnclaveVerifyArgs) { args.Answer.EventLog = []byte{0x01} },
		func(args *EnclaveVerifyArgs) { args.Answer.Evidence = []byte("no report") },
	} {
		args := world.args(good)
		edit(args)
		refusals = append(refusals, args)
	}
	for _, args := range refusals {
		if _, err := world.verifier.Verify(context.Background(), args); err == nil {
			t.Fatal("a refusal passed")
		}
	}
	cathedral := world.args(good)
	cathedral.Approved = &protocol.EnclaveFields{Provider: EnclaveProviderCathedral}
	cathedral.Provider = EnclaveProviderCathedral
	if _, err := world.verifier.Verify(context.Background(), cathedral); err == nil {
		t.Fatal("cathedral passed")
	}
	if _, err := world.verifier.Verify(context.Background(), world.args(good)); err != nil {
		t.Fatal(err)
	}
	log.flush()
	document := testSupportLogBundle(t, log, nil).Document
	got := []string{}
	for _, event := range document.Events {
		if event.Component != "enclave" {
			continue
		}
		line := event.Code + " " + event.Severity
		if check, ok := event.Fields["enclave_verify_check"]; ok {
			line += " " + check.(string)
		}
		if len(event.Fields) > 1 || (event.Code != "evidence_refused" && len(event.Fields) != 0) {
			t.Errorf("%s has fields %v", event.Code, event.Fields)
		}
		got = append(got, line)
	}
	want := []string{
		"evidence_refused failed approval",
		"evidence_refused failed form",
		"evidence_refused failed attest",
		"evidence_unattested info",
		"evidence_verified info",
	}
	if !slices.Equal(got, want) {
		t.Errorf("enclave events %q, want %q", got, want)
	}
	if refused := testSupportLogEvents(document, "support_log.field_refused"); len(refused) != 0 {
		t.Errorf("the verifier passed undeclared fields: %v", refused)
	}
}
