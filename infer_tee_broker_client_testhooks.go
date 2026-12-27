//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The device's client of the broker's TEE routes (infer_tee_broker_client.go) for the broker's own tests, which serve
// the real routes: one prepare and one invoke as the TEE path sends them, the stream read back as the path reads it. The
// client's wire, bounds and refusals stay its own; only the credentials and the catalog are the test's.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
)

// What NewComputeTeeBrokerClientForTest builds on.
type ComputeTeeBrokerClientTestArgs struct {
	// The broker's https base url, and the client that reaches it.
	BaseUrl    string
	HttpClient *http.Client
	// The compute token every request carries.
	Token string
	// The catalog version every call asks under.
	CatalogVersion uint64
	// Nil reads DefaultInferSettings.
	Settings *InferSettings
	// The same clock as the fixture's policy and certificate verifier. Nil reads real time.
	Clock Clock
}

// The device's client of the broker's TEE routes, for a test.
type ComputeTeeBrokerClientTest struct {
	broker *inferComputeTeeBroker
}

// What a test's prepare answered: each instance's id and the nonces granted to it, in the broker's order, and the
// catalog version it was asked under.
type ComputeTeePreparedTest struct {
	CatalogVersion uint64
	InstanceIds    []string
	Nonces         map[string][]string
}

// One invoke as the TEE path sends it.
type ComputeTeeInvokeTestArgs struct {
	Model           string
	RequestId       Id
	AgentId         *Id
	CatalogVersion  uint64
	InstanceId      string
	Nonce           string
	MaxInputTokens  uint32
	MaxOutputTokens uint32
	Stream          bool
	Envelope        []byte
}

// What a test's invoke read: the answer's body to its end or its failure, and the broker's charge once read.
type ComputeTeeInvokeTestAnswer struct {
	// The status of a call that the broker says nothing ran for; 0 for any other.
	Refused int
	// The status the path reads: the provider's or the broker's where one refused the call.
	StatusCode int
	Answer     []byte
	ReadError  error
	ChargeId   *Id
	Usage      *InferUsage
}

// The client over args.
func NewComputeTeeBrokerClientForTest(args *ComputeTeeBrokerClientTestArgs) (*ComputeTeeBrokerClientTest, error) {
	if args == nil || args.HttpClient == nil || args.Token == "" || args.CatalogVersion == 0 {
		return nil, errors.New("TEE broker client fixture needs a transport, a token and a catalog version")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	client, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     args.BaseUrl,
		Credentials: &computeTeeTestCredentials{accessToken: args.Token},
		Settings:    settings,
		HttpClient:  args.HttpClient,
		Clock:       args.Clock,
	})
	if err != nil {
		return nil, err
	}
	catalog := &computeTeeTestCatalog{version: args.CatalogVersion}
	broker, err := newInferComputeTeeBroker(&inferComputeTeeBrokerArgs{
		Settings: settings,
		Clock:    args.Clock,
		Client:   func() (*ComputeServiceClient, error) { return client, nil },
		Catalog:  func() (inferTeeCatalogVersions, error) { return catalog, nil },
	})
	if err != nil {
		return nil, err
	}
	return &ComputeTeeBrokerClientTest{broker: broker}, nil
}

// Prepares model for requestId under the signed policy's version.
func (self *ComputeTeeBrokerClientTest) Prepare(ctx context.Context, model string, requestId Id, agentId *Id, policyVersion uint64) (*ComputeTeePreparedTest, error) {
	answer, err := self.broker.Prepare(ctx, &inferTeePrepareRequest{
		Name:          model,
		RequestId:     requestId,
		PolicyVersion: policyVersion,
		AgentId:       agentId,
	})
	if err != nil {
		return nil, err
	}
	prepared := &ComputeTeePreparedTest{CatalogVersion: answer.CatalogVersion, Nonces: map[string][]string{}}
	for _, instance := range answer.Instances {
		prepared.InstanceIds = append(prepared.InstanceIds, instance.InstanceId)
		prepared.Nonces[instance.InstanceId] = instance.Nonces
	}
	return prepared, nil
}

// Invokes once and reads the stream to its end.
func (self *ComputeTeeBrokerClientTest) Invoke(ctx context.Context, args *ComputeTeeInvokeTestArgs) (*ComputeTeeInvokeTestAnswer, error) {
	relayed, err := self.broker.Invoke(ctx, &inferTeeInvokeRequest{
		Name:            args.Model,
		RequestId:       args.RequestId,
		CatalogVersion:  args.CatalogVersion,
		InstanceId:      args.InstanceId,
		Nonce:           args.Nonce,
		MaxInputTokens:  args.MaxInputTokens,
		MaxOutputTokens: args.MaxOutputTokens,
		AgentId:         args.AgentId,
		Stream:          args.Stream,
		Method:          http.MethodPost,
		Envelope:        args.Envelope,
	})
	if err != nil {
		return nil, err
	}
	defer relayed.Body.Close()
	answer := &ComputeTeeInvokeTestAnswer{StatusCode: relayed.StatusCode}
	if relayed.Refused {
		answer.Refused = relayed.StatusCode
	}
	answer.Answer, answer.ReadError = io.ReadAll(relayed.Body)
	if charge := relayed.Charge(); charge != nil {
		chargeId := charge.ChargeId
		answer.ChargeId = &chargeId
		answer.Usage = charge.Usage
	}
	return answer, nil
}

// One fixed token, never renewed.
type computeTeeTestCredentials struct {
	accessToken string
}

// See computeServiceCredentials.
func (self *computeTeeTestCredentials) token(ctx context.Context) (string, error) {
	return self.accessToken, nil
}

// See computeServiceCredentials.
func (self *computeTeeTestCredentials) forget() {}

// See computeServiceCredentials: the broker checks no per-request proof yet (computeservice's auth.go, QD-1239).
func (self *computeTeeTestCredentials) proof(method string, url string, accessToken string) (string, error) {
	return "test-proof", nil
}

// A catalog at one version.
type computeTeeTestCatalog struct {
	version uint64
}

// See inferTeeCatalogVersions.
func (self *computeTeeTestCatalog) WithVersion(ctx context.Context, ask func(version uint64) error) error {
	return ask(self.version)
}
