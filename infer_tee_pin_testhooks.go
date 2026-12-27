//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The pairs a Sidecar's own TEE path keeps, and the first-token times it measured (infer_tee_pin.go, infer_tee_pair.go;
// DESIGN-COMPUTE §6.6.1), read for a test outside the package. A provider sees the one instance a run is sent to and
// never its second, and only the device knows the times it chose by, so a test that must hold every pair to distinct
// machines and holders (TEE-2), or a choice to the times behind it (TEE-1), can read them nowhere else. Those read alone:
// no draw, no use is counted, and nothing here can set a pair or a time. SetInferTeeClockForTest gives the path a clock
// the test moves.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"time"
)

// One member of a run's pair, as the device verified it.
type InferTeeTargetForTest struct {
	InstanceId string
	KeySha256  [sha256.Size]byte
	// The digest the device tells two machines apart by, zero where the evidence authenticated none.
	Chip [sha256.Size]byte
	// Empty for an anonymous holder.
	Holder string
}

// One run's pair on one provider model.
type InferTeePairForTest struct {
	RunId           Id
	Conversation    string
	Provider        string
	ProviderModelId string
	// The instance the run keeps.
	First InferTeeTargetForTest
	// Its second, with an empty id where the draw gave none.
	Second InferTeeTargetForTest
}

// Every pair device's TEE path keeps now, in no order.
func InferTeePairsForTest(device *Sidecar) ([]*InferTeePairForTest, error) {
	path, err := inferTeePathForTest(device)
	if err != nil {
		return nil, err
	}
	path.pins.stateLock.Lock()
	defer path.pins.stateLock.Unlock()
	pairs := make([]*InferTeePairForTest, 0, len(path.pins.pins))
	for key, pin := range path.pins.pins {
		pairs = append(pairs, &InferTeePairForTest{
			RunId:           key.runId,
			Conversation:    key.conversation,
			Provider:        key.provider,
			ProviderModelId: key.providerModelId,
			First:           inferTeeTargetForTest(pin.primary),
			Second:          inferTeeTargetForTest(pin.second),
		})
	}
	return pairs, nil
}

// Whether device's TEE path holds an admission fetched ahead of runId's next call.
func InferTeeAheadForTest(device *Sidecar, runId Id) (bool, error) {
	path, err := inferTeePathForTest(device)
	if err != nil {
		return false, err
	}
	path.pins.stateLock.Lock()
	defer path.pins.stateLock.Unlock()
	for key, pin := range path.pins.pins {
		if key.runId == runId && pin.ahead != nil {
			return true, nil
		}
	}
	return false, nil
}

// The time to the first token the device measured of one instance, and the prompt band it was measured in, from 0 for
// the shortest.
type InferTeeFirstTokenForTest struct {
	Target  InferTeeTargetForTest
	Band    int
	Latency time.Duration
}

// Every first-token time device's TEE path holds now, in no order.
func InferTeeFirstTokensForTest(device *Sidecar) ([]*InferTeeFirstTokenForTest, error) {
	path, err := inferTeePathForTest(device)
	if err != nil {
		return nil, err
	}
	path.pins.stateLock.Lock()
	defer path.pins.stateLock.Unlock()
	firstTokens := make([]*InferTeeFirstTokenForTest, 0, len(path.pins.samples))
	for timing, sample := range path.pins.samples {
		firstTokens = append(firstTokens, &InferTeeFirstTokenForTest{
			Target: inferTeeTargetForTest(timing.target), Band: timing.band, Latency: sample.latency,
		})
	}
	return firstTokens, nil
}

// Ages the evidence, passes, nonces and first-token times of device's TEE path by clock, for a case that moves the time
// between a run's calls. Everything else of the device keeps its own clock, since the platform judges a device's proofs
// at real time. Before the path's first call.
func SetInferTeeClockForTest(device *Sidecar, clock Clock) error {
	path, err := inferTeePathForTest(device)
	if err != nil {
		return err
	}
	broker, ok := path.broker.(*inferComputeTeeBroker)
	if !ok || clock == nil {
		return errors.New("a TEE path's clock for a test: a clock, and a path on the broker's own client")
	}
	verifier, err := path.verifier()
	if err != nil {
		return err
	}
	clocked, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy: verifier.policy, Collateral: verifier.collateral, Gpus: verifier.gpus, Dialer: verifier.dialer,
		Name: verifier.name, Settings: verifier.settings, Clock: clock, Log: verifier.log,
	})
	if err != nil {
		return err
	}
	clockedBroker := *broker
	clockedBroker.clock = clock
	path.verifier = func() (*AttestVerifier, error) { return clocked, nil }
	path.broker = &clockedBroker
	return nil
}

// The TEE path device built for itself.
func inferTeePathForTest(device *Sidecar) (*inferTeePath, error) {
	if device == nil {
		return nil, errors.New("a TEE path for a test: a Sidecar")
	}
	infer, err := sidecarComputeComponent[sidecarInfer](device, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	path, ok := infer.router.remotePaths.paths[InferCatalogKindTee].(*inferTeePath)
	if !ok {
		return nil, errors.New("a TEE path for a test: this Sidecar has none of its own")
	}
	return path, nil
}

// What a test reads of one kept target.
func inferTeeTargetForTest(kept inferTeeTarget) InferTeeTargetForTest {
	return InferTeeTargetForTest{InstanceId: kept.instance, KeySha256: kept.key, Chip: kept.chip, Holder: kept.holder}
}
