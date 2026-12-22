//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The production TEE path of an enrolled fixture device (NewEnrolledDirectInferForTest), over the fixture's broker and
// policy: its evidence tunnel, collateral cache, NRAS client, verifier, nonce record, run salts and charge check are the
// ones a Sidecar's own path holds. Only the roots an evidence host's certificate chains to are the test's.

package sidecar

import (
	"crypto/x509"
	"errors"
	"net/http"
)

// The TEE half of an enrolled fixture.
type EnrolledTeeInferTestArgs struct {
	// The test roots of the evidence hosts, which the device's TLS inside the broker's tunnel trusts in the system's
	// place.
	EvidenceRoots *x509.CertPool
	// What reaches the broker's tunnel, whose WebSocket takes the dialer and the TLS config of an *http.Transport; nil
	// takes BrokerHttp, which a case that wraps its transport to watch the device's requests may not leave one.
	TunnelHttp *http.Client
	// Nil takes the device's.
	Settings *AttestSettings
	// The clock evidence, nonces and prepares are aged by, where a case moves the time between a run's calls; nil takes
	// the fixture's own.
	Clock Clock
	// Runs each admission fetched ahead of a run's next call, so a case can wait for it; nil fetches it on a goroutine
	// of its own, as a device does.
	Ahead func(fetch func())
	// Stands in front of the path, for a case that changes what a run sends or is told; nil for none.
	Front func(next InferRemotePath) InferRemotePath
}

// The TEE path over args' broker, policy and evidence roots, asking under catalog's versions.
func newEnrolledTeePathForTest(args *EnrolledDirectInferTestArgs, client *ComputeServiceClient, catalog *inferRemoteCatalog) (InferRemotePath, error) {
	device, tee := args.Device, args.Tee
	if tee.EvidenceRoots == nil {
		return nil, errors.New("TEE inference fixture needs its evidence hosts' roots")
	}
	attest := tee.Settings
	if attest == nil {
		attest = device.settings.Attest
	}
	if attest == nil {
		attest = DefaultAttestSettings()
	}
	clock := tee.Clock
	if clock == nil {
		clock = args.Clock
	}
	if clock == nil {
		clock = device.clock
	}
	infer := device.settings.Infer
	reach := client
	if tee.TunnelHttp != nil {
		var err error
		if reach, err = newComputeServiceClient(&computeServiceClientArgs{
			BaseUrl:     infer.ComputeServiceUrl,
			Credentials: &computeServiceSidecarCredentials{sidecar: device, resource: infer.ComputeServiceUrl},
			Settings:    infer,
			HttpClient:  tee.TunnelHttp,
			Clock:       clock,
			Log:         device.log,
		}); err != nil {
			return nil, err
		}
	}
	tunnel := &AttestTunnel{client: reach, settings: attest, rootCAs: tee.EvidenceRoots, log: device.log}
	collateral, err := NewAttestCollateralClient(&AttestCollateralClientArgs{
		Settings: attest, CacheUrl: infer.ComputeServiceUrl, CacheHttpClient: args.BrokerHttp, Clock: clock, Log: device.log,
	})
	if err != nil {
		return nil, err
	}
	nras, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: tunnel, Settings: attest, Clock: clock})
	if err != nil {
		return nil, err
	}
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy: args.Policy.PolicyCurrent, Collateral: collateral, Gpus: nras, Dialer: tunnel,
		Settings: attest, Clock: clock, Log: device.log,
	})
	if err != nil {
		return nil, err
	}
	broker, err := newInferComputeTeeBroker(&inferComputeTeeBrokerArgs{
		Settings: infer,
		Client:   func() (*ComputeServiceClient, error) { return client, nil },
		Catalog:  func() (inferTeeCatalogVersions, error) { return catalog, nil },
		Clock:    clock,
		Log:      device.log,
	})
	if err != nil {
		return nil, err
	}
	supportLog := SupportLogOrNone(device.settings.SupportLog)
	path, err := newInferTeePath(&inferTeePathArgs{
		Settings:   infer,
		Broker:     broker,
		Gate:       args.Policy,
		Salts:      &inferSidecarDirectSalts{sidecar: device},
		Verifier:   func() (*AttestVerifier, error) { return verifier, nil },
		Nonces:     newSidecarInferTeeNonceStore(device, infer),
		Charges:    &inferSidecarTeeCharges{sidecar: device, supportLog: supportLog},
		Log:        device.log,
		SupportLog: supportLog,
		Ahead:      tee.Ahead,
	})
	if err != nil {
		return nil, err
	}
	if tee.Front == nil {
		return path, nil
	}
	return tee.Front(path), nil
}
