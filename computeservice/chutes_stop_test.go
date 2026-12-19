// A paid relay may wait for service metadata, key material and a signature after admission.
// Exercise stops at those boundaries over the real adapter and synthetic transports.
package computeservice

import (
	"context"
	"errors"
	"testing"
)

// Missing and unreadable primary state must fail closed. A stop during signing cannot recall an
// existing signature, but the authorization must never reach a provider.
func TestChutesGammaStopsPaidUse(t *testing.T) {
	for _, stage := range []string{"missing", "unreadable", "publisher", "signature"} {
		t.Run(stage, func(t *testing.T) {
			w := newTestTeeRelay(t)
			api := newTestChutesGamma(t)
			provider := api.provider(t, w)
			signatures := 0
			switch stage {
			case "missing":
				provider.args.paymentStopped = nil
			case "unreadable":
				provider.args.paymentStopped = func(context.Context) (bool, error) { return false, errors.New("read failed") }
			case "publisher":
				provider.args.paymentStopped = func(context.Context) (bool, error) { return api.documents > 0, nil }
			case "signature":
				signatures = 1
				provider.args.paymentStopped = func(context.Context) (bool, error) { return api.signed > 0, nil }
			}
			call := &ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte("sealed")}
			stream, err := provider.Invoke(t.Context(), call)
			if stream != nil {
				stream.Body.Close()
			}
			if stream != nil || !errors.Is(err, errComputeTeeRefused) || api.documents != 1 || api.signed != signatures || api.lastNonce != 0 {
				t.Fatalf("documents %d, signatures %d, received nonce %d, result %v", api.documents, api.signed, api.lastNonce, err)
			}
			if amount, err := provider.Balance(t.Context()); err != nil || amount != 12_345_000 {
				t.Fatalf("reconciliation lost access to the account after a stop, balance %d, error %v", amount, err)
			}
		})
	}
}

// The fallback must recheck the primary after reading the key. Only the instance list reaches
// the provider and the broker records a release of both holds before returning.
func TestComputeChutesStopsFallbackAfterKeyRead(t *testing.T) {
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	provider := newTestChutesProvider(t, w, api, testChutesProviderCredentials)
	readCount := 0
	provider.args.Credentials = func() ([]byte, error) {
		readCount++
		return []byte(testChutesProviderCredentials), nil
	}
	provider.args.paymentStopped = func(context.Context) (bool, error) { return readCount > 1, nil }
	adapter, err := provider.teeAdapter(w.pinned)
	if err != nil {
		t.Fatal(err)
	}
	w.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: w}
	w.prepare(t)
	charge, err := w.run(t)
	exposure, held := w.accountStore.exposure()
	if charge != nil || !errors.Is(err, errComputeTeeRefused) || readCount != 2 || len(api.requests()) != 1 ||
		held != 0 || exposure.unreflectedUnits != 0 || !w.operations.finished || w.operations.decision == nil ||
		!w.operations.decision.release || !w.operations.decision.accountHeld {
		t.Fatalf("key reads %d, requests %d, holds %d, decision %+v, error %v", readCount, len(api.requests()), held, w.operations.decision, err)
	}
}
