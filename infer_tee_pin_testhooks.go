//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The pairs a Sidecar's own TEE path keeps, and the first-token times it measured (infer_tee_pin.go, infer_tee_pair.go;
// DESIGN-COMPUTE §6.6.1), read for a test outside the package. A provider sees the one instance a run is sent to and
// never its second, and only the device knows the times it chose by, so a test that must hold every pair to distinct
// machines and holders (TEE-2), or a choice to the times behind it (TEE-1), can read them nowhere else. It reads alone:
// no draw, no use is counted, and nothing here can set a pair or a time.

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

func inferTeeTargetForTest(kept inferTeeTarget) InferTeeTargetForTest {
	return InferTeeTargetForTest{InstanceId: kept.instance, KeySha256: kept.key, Chip: kept.chip, Holder: kept.holder}
}
