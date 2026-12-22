//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The TEE path of an enrolled device for a world that stands in for the provider and its evidence alone
// (CTEST-M15-01). The path, its pins and nonces ahead, the device's nonce record, its run salts, its charge watch and
// its client of the broker's TEE routes are the product's (infer_tee_path.go). The world gives the policy its test
// signer signed, a verifier whose evidence tunnel ends at its own hosts, and the transport to its broker.

package sidecar

import (
	"errors"
	"net/http"
)

// What NewEnrolledTeePathForTest builds on.
type EnrolledTeePathTestArgs struct {
	// Required: the enrolled device.
	Device *Sidecar
	// Required: the gate over the policy its signer signed.
	Policy *ComputePolicyGate
	// Required: the device's verifier, whose clock the path reads.
	Verifier *AttestVerifier
	// Required: what reaches the broker.
	BrokerHttp *http.Client
	// The clock a prepare's lifetime is read on; nil takes the device's.
	Clock Clock
	// Runs each admission fetched ahead of a run's next call; nil fetches on a goroutine of its own, as a device does.
	Ahead func(fetch func())
}

// The device's TEE path over args, which EnrolledDirectInferTestArgs.TeePath takes.
func NewEnrolledTeePathForTest(args *EnrolledTeePathTestArgs) (InferRemotePath, error) {
	if args == nil || args.Device == nil || args.Policy == nil || args.Verifier == nil || args.BrokerHttp == nil {
		return nil, errors.New("TEE path fixture needs an enrolled device, a policy gate, a verifier and a broker transport")
	}
	device := args.Device
	settings := device.settings.Infer
	clock := args.Clock
	if clock == nil {
		clock = device.clock
	}
	client, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     settings.ComputeServiceUrl,
		Credentials: &computeServiceSidecarCredentials{sidecar: device, resource: settings.ComputeServiceUrl},
		Settings:    settings,
		HttpClient:  args.BrokerHttp,
		Clock:       clock,
		Log:         device.log,
	})
	if err != nil {
		return nil, err
	}
	fetcher := &enrolledDirectInferTestBroker{client: client}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx: device.ctx, Fetcher: fetcher, Policy: args.Policy.PolicyCurrent, Settings: settings, Clock: clock, Log: device.log,
	})
	if err != nil {
		return nil, err
	}
	fetcher.catalog = catalog
	broker, err := newInferComputeTeeBroker(&inferComputeTeeBrokerArgs{
		Settings: settings,
		Client:   func() (*ComputeServiceClient, error) { return client, nil },
		Catalog:  func() (inferTeeCatalogVersions, error) { return catalog, nil },
		Clock:    clock,
		Log:      device.log,
	})
	if err != nil {
		return nil, err
	}
	supportLog := SupportLogOrNone(device.settings.SupportLog)
	return newInferTeePath(&inferTeePathArgs{
		Settings:   settings,
		Broker:     broker,
		Gate:       args.Policy,
		Salts:      &inferSidecarDirectSalts{sidecar: device},
		Verifier:   func() (*AttestVerifier, error) { return args.Verifier, nil },
		Nonces:     newSidecarInferTeeNonceStore(device, settings),
		Charges:    &inferSidecarTeeCharges{sidecar: device, supportLog: supportLog},
		Log:        device.log,
		SupportLog: supportLog,
		Ahead:      args.Ahead,
	})
}
