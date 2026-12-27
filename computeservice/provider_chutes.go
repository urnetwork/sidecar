// Chutes' provider adapter (DESIGN-COMPUTE §4.4's Chutes row, §4.6, §5.6, §6.6's TEE path; R-PROV-6, D-PROV-1,
// D-PROV-4; AU-29's teep-device-broker-path): Chutes (SN64), the first TEE inference provider, as the registry holds
// every provider, with Chutes' broker half (broker_chutes.go) behind it. The broker's TEE path takes its adapter for one
// signed route from teeAdapter, and its beacon fetch (broker_beacon.go) reads Evidence:
//
//	InstanceKeys  the chute's instances, keys and one-use nonces through the adapter's instance list, on the route the
//	              newest verified policy pins for the chute (computeTeeRouteOf), copied within the broker's instance
//	              limits and read within its prepare timeout
//	Invoke        one call through the adapter's invoke on that route: the envelope unread, the four headers, no
//	              redirect or retry, Chutes' invocation id read from the confirmed header; the hold and the operation
//	              row are the broker's (§9.7), which sends through teeAdapter under them
//	Evidence      GET https://<evidence.host><evidence.path, {model} the chute>?nonce=<hex>, sent without URnetwork's
//	              key as a device sends it (attest_chutes.go), and the one entry of the answer's evidence[] naming the
//	              instance asked, relayed byte for byte under chutes-e2e-v1. The broker verifies none of it (§5.6)
//	Usage         through the deployment's authenticated read by invocation. Absent that read the provider
//	              refuses. Settlement separately authenticates the pre-dispatch binding and exact billed units.
//	Catalog       the pinned chutes of Chutes' public model list, at its prices, and Chutes' count of each one's
//	              instances once a capture confirms its names (provider_chutes_catalog.go)
//  Payment       SN64 gamma at the configured triple after a live services.json check at each gate.
//                Only the explicit K-112 fallback uses the prepaid API key instead.
//  Balance       gamma's account in nano-USD, read under K_P (CO-97).
//
// The adapter builds only where its settings name the response header that carries Chutes' invocation id, which no
// capture of the live API confirms yet (ComputeChutesTeeSettings.InvocationIdHeader; K-112, owner item 4), so the
// registry's constructor refuses on the defaults and no deployment serves Chutes, whose compute_provider row reads
// gated only once G-PROV-chutes passes. Only the K-112 fallback reads the api_key in compute-providers.yml, read
// at each call that sends it; none of these shapes has met Chutes' live API (QD-1233).
//
// Safe for concurrent use: the provider holds only its args and settings, and every call reads the policy and the key
// anew.

package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
)

// What the provider refuses with: no route the policy pins, no key, an answer that is not whole, or a call it does not
// make. errors.Is matches it; the message says which, never the key.
var errComputeChutesProvider = errors.New("chutes")

// Chutes' provider's settings.
type ComputeChutesProviderSettings struct {
	// The public treasury configuration. Gamma and K-112 fallback are mutually exclusive.
	Gamma        *GammaTreasuryConfig
	UsdcFallback bool
	// Bounds on the SN64 service and payment reads, independent of model responses.
	PaymentMaxByteCount int64
	PaymentTimeout      time.Duration
	// The adapter's bounds and Chutes' documented facts, its unconfirmed invocation id header among them.
	Tee *ComputeChutesTeeSettings
	// The broker's TEE bounds the provider's reads take: the instance list's limits, and the prepare and invoke
	// timeouts where the caller's context sets no deadline.
	Broker *ComputeTeeBrokerSettings
	// Chutes' evidence format, which the device reads too (attest_chutes.go): the longest answer, the longest instance
	// id and how long a read may take, at the device's defaults, so both ends hold one bound.
	Attest *sidecar.AttestSettings
	// Chutes' public model list, asked without a key, and the longest answer read (provider_chutes_catalog.go).
	ModelsUrl           string
	CatalogMaxByteCount int
	// Chutes' count of each model's instances, asked without a key once a capture confirms its names.
	Instances *ComputeChutesInstancesSettings
}

// The defaults, the only place one is set.
func DefaultComputeChutesProviderSettings() *ComputeChutesProviderSettings {
	return &ComputeChutesProviderSettings{
		PaymentMaxByteCount: 64 * 1024,
		PaymentTimeout:      10 * time.Second,
		Tee:                 DefaultComputeChutesTeeSettings(),
		Broker:              DefaultComputeTeeBrokerSettings(),
		Attest:              sidecar.DefaultAttestSettings(),
		ModelsUrl:           computeChutesModelsUrl,
		CatalogMaxByteCount: 8 * 1024 * 1024,
		Instances:           DefaultComputeChutesInstancesSettings(),
	}
}

// An error for settings no provider could call Chutes under: the adapter's (an unconfirmed invocation id header
// among them), the broker's, or an evidence bound or timeout that is not positive, or
// no model list to read.
func (self *ComputeChutesProviderSettings) Validate() error {
	if self == nil || self.Tee == nil || self.Broker == nil || self.Attest == nil {
		return errors.New("chutes: no settings")
	}
	if self.PaymentTimeout <= 0 || self.PaymentMaxByteCount <= 0 || self.PaymentMaxByteCount == math.MaxInt64 {
		return errors.New("chutes: payment reads require positive bounds")
	}
	if self.Gamma != nil {
		triple, err := self.Gamma.Triple(ComputeProviderIdChutes)
		if err != nil || triple.Netuid != computeChutesNetuid || self.UsdcFallback {
			return errors.New("chutes: gamma requires its SN64 triple with fallback off")
		}
	}
	if err := self.Instances.Validate(); err != nil {
		return err
	}
	if err := self.Tee.Validate(); err != nil {
		return err
	}
	if err := self.Broker.Validate(); err != nil {
		return err
	}
	if self.Attest.ChutesEvidenceMaxByteCount <= 0 || self.Attest.ChutesInstanceIdMaxByteCount <= 0 ||
		self.Attest.ChutesEvidenceTimeout <= 0 {
		return errors.New("chutes: every evidence bound and its timeout must be positive")
	}
	return self.validateCatalog()
}

// Registers Chutes' adapter, which refuses to build on the defaults (the file header).
func init() {
	registerComputeProvider(ComputeProviderIdChutes, func(args *ComputeProviderArgs) (ComputeProvider, error) {
		settings := DefaultComputeChutesProviderSettings()
		if args != nil && args.Settings != nil && args.Settings.Chutes != nil {
			settings = args.Settings.Chutes
		}
		provider, err := newChutesProvider(args, settings)
		if err != nil {
			return nil, err
		}
		return provider, nil
	})
}

// Chutes' adapter. See the file header.
type chutesProvider struct {
	ComputeProviderBase
	args     *ComputeProviderArgs
	reach    *computeDirectProviderReach
	settings *ComputeChutesProviderSettings
}

var _ ComputeProvider = (*chutesProvider)(nil)

// Chutes' adapter over args and settings, refused where the settings do not validate, which the defaults do not. It
// does no I/O.
func newChutesProvider(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) (*chutesProvider, error) {
	if args == nil || args.Settings == nil || args.Policy == nil || (args.Credentials == nil && (settings == nil || settings.Gamma == nil)) {
		return nil, errors.New("chutes: no args, policy or credentials")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	built := *args
	built.Id = ComputeProviderIdChutes
	if built.Clock == nil {
		built.Clock = sidecar.RealClock{}
	}
	if built.HttpClient == nil {
		built.HttpClient = &http.Client{}
	}
	return &chutesProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdChutes},
		args:                &built,
		settings:            settings,
		reach:               newComputeDirectProviderReach(&built),
	}, nil
}

// Chutes' section of compute-providers.yml.
type computeChutesCredentials struct {
	ApiKey string `yaml:"api_key"`
}

// URnetwork's API key at Chutes, read at each call; an error naming no value where the section does not read or names
// none.
func (self *chutesProvider) apiKey(ctx context.Context) (string, error) {
	if self.args.Credentials == nil {
		return "", errors.New("chutes: no fallback credentials")
	}
	section, err := self.args.Credentials()
	if err != nil {
		return "", fmt.Errorf("%w: no section in compute-providers.yml", errComputeChutesProvider)
	}
	credentials := &computeChutesCredentials{}
	decoder := yaml.NewDecoder(bytes.NewReader(section))
	decoder.KnownFields(true)
	if err := decoder.Decode(credentials); err != nil || credentials.ApiKey == "" {
		// never the error's text, which may quote the key
		return "", fmt.Errorf("%w: its section of compute-providers.yml holds no api_key", errComputeChutesProvider)
	}
	testHookSecret(computeProviderCredentialsSecretKind, []byte(credentials.ApiKey))
	return credentials.ApiKey, ctx.Err()
}

// The newest verified policy's Chutes line, refused where the broker holds no policy or the policy lists no Chutes.
func (self *chutesProvider) policyLine() (*sidecar.ComputePolicyProvider, error) {
	policy := self.args.Policy()
	if policy == nil {
		return nil, fmt.Errorf("%w: no verified compute policy, so no route to reach", errComputeChutesProvider)
	}
	provider := policy.Provider(string(ComputeProviderIdChutes))
	if provider == nil {
		return nil, fmt.Errorf("%w: the policy lists no Chutes line", errComputeChutesProvider)
	}
	return provider, nil
}

// The signed route for the chute modelId, refused where the policy pins none.
func (self *chutesProvider) teeRoute(modelId string) (computeTeeRoute, error) {
	provider, err := self.policyLine()
	if err != nil {
		return computeTeeRoute{}, err
	}
	route, ok := computeTeeRouteOf(provider, modelId)
	if !ok {
		return computeTeeRoute{}, fmt.Errorf("%w: the policy pins no TEE route for chute %q", errComputeChutesProvider, modelId)
	}
	return route, nil
}

// The service document, account key and signer can each block after the broker's last admission check.
func (self *chutesProvider) canInvoke(ctx context.Context) bool {
	if self.args.paymentStopped == nil {
		return false
	}
	stopped, err := self.args.paymentStopped(ctx)
	return !stopped && err == nil && ctx.Err() == nil
}

// The broker half bound to route, over this provider's key, transport and clock: what the broker's TEE path sends a
// call through under its operation (broker_tee_settle.go). It does no I/O.
func (self *chutesProvider) teeAdapter(route computeTeeRoute) (*computeChutesTeeAdapter, error) {
	payment := self.Payment()
	if payment.Method == ComputeProviderPaymentNone {
		return nil, errors.New("chutes: no tested gamma route or approved fallback")
	}
	transport := self.args.HttpClient.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	return newComputeChutesTeeAdapter(&computeChutesTeeArgs{
		settings:  self.settings.Tee,
		route:     route,
		apiKey:    self.apiKey,
		authorize: self.authorizeGammaRequest(payment),
		permit:    self.permitGammaSpend(payment),
		canInvoke: self.canInvoke,
		transport: transport,
		now:       self.args.Clock.Now,
		log:       self.args.Log,
	})
}

// The exclusive deadline a read sends under: the context's, else timeout from now.
func (self *chutesProvider) until(ctx context.Context, timeout time.Duration) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return self.args.Clock.Now().Add(timeout)
}

// See ComputeProvider: the chute's instances through the adapter (the file header's InstanceKeys row).
func (self *chutesProvider) InstanceKeys(ctx context.Context, modelId string) ([]*ComputeInstanceKey, error) {
	route, err := self.teeRoute(modelId)
	if err != nil {
		return nil, err
	}
	adapter, err := self.teeAdapter(route)
	if err != nil {
		return nil, err
	}
	limits := self.settings.Broker.Instances
	keys, _, err := adapter.instanceKeys(ctx, route, self.until(ctx, self.settings.Broker.PrepareTimeout), limits)
	if err != nil {
		return nil, err
	}
	return copyComputePrepareInstances(keys, limits)
}

// See ComputeProvider: one call through the adapter (the file header's Invoke row). A call that is not whole is refused
// before anything is sent.
func (self *chutesProvider) Invoke(ctx context.Context, call *ComputeInvoke) (*ComputeInvokeStream, error) {
	if call == nil {
		return nil, fmt.Errorf("%w: no call", errComputeChutesProvider)
	}
	route, err := self.teeRoute(call.ModelId)
	if err != nil {
		return nil, err
	}
	adapter, err := self.teeAdapter(route)
	if err != nil {
		return nil, err
	}
	dispatch := computeTeeDispatch{route: route, instance: call.InstanceId, nonceHash: sha256.Sum256([]byte(call.E2eNonce))}
	stream, _, err := adapter.invoke(ctx, dispatch, self.until(ctx, self.settings.Broker.InvokeTimeout), *call)
	return stream, err
}

// Chutes' evidence answer as far as Evidence reads it: each entry kept whole, its instance id read.
type computeChutesEvidenceList struct {
	Evidence []json.RawMessage `json:"evidence"`
}

// One entry's instance id.
type computeChutesEvidenceEntry struct {
	InstanceId *string `json:"instance_id"`
}

// See ComputeProvider: the instance's entry of the chute's evidence for nonce (the file header's Evidence row). An
// answer that is not whole, names the instance in no entry or in more than one, or comes past its bound is refused.
func (self *chutesProvider) Evidence(ctx context.Context, modelId string, instanceId string, nonce []byte) (*ComputeEvidence, error) {
	if instanceId == "" || self.settings.Attest.ChutesInstanceIdMaxByteCount < len(instanceId) {
		return nil, fmt.Errorf("%w: no instance to read evidence for", errComputeChutesProvider)
	}
	entries, err := self.evidenceEntries(ctx, modelId, nonce)
	if err != nil {
		return nil, err
	}
	var found json.RawMessage
	for _, entry := range entries {
		if entry.instanceId != instanceId {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: evidence names the instance twice", errComputeChutesProvider)
		}
		found = entry.document
	}
	if found == nil {
		return nil, fmt.Errorf("%w: evidence names no such instance", errComputeChutesProvider)
	}
	return &ComputeEvidence{Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: bytes.Clone(found)}, nil
}

var _ computeModelEvidenceProvider = (*chutesProvider)(nil)

// See computeModelEvidenceProvider: every instance's entry of one read of the chute's evidence for nonce, which is how
// Chutes answers it. An answer that names an instance twice is refused whole.
func (self *chutesProvider) ModelEvidence(ctx context.Context, modelId string, nonce []byte) (map[string]*ComputeEvidence, error) {
	entries, err := self.evidenceEntries(ctx, modelId, nonce)
	if err != nil {
		return nil, err
	}
	evidence := make(map[string]*ComputeEvidence, len(entries))
	for _, entry := range entries {
		if _, repeated := evidence[entry.instanceId]; repeated {
			return nil, fmt.Errorf("%w: evidence names an instance twice", errComputeChutesProvider)
		}
		evidence[entry.instanceId] = &ComputeEvidence{Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: bytes.Clone(entry.document)}
	}
	return evidence, nil
}

// One entry of Chutes' evidence answer: its instance id, and the entry whole.
type computeChutesEvidence struct {
	instanceId string
	document   json.RawMessage
}

// One read of the chute's evidence for nonce, at the endpoint the policy pins: its entries as answered.
func (self *chutesProvider) evidenceEntries(ctx context.Context, modelId string, nonce []byte) ([]computeChutesEvidence, error) {
	attest := self.settings.Attest
	if len(nonce) == 0 {
		return nil, fmt.Errorf("%w: no nonce to read evidence for", errComputeChutesProvider)
	}
	provider, err := self.policyLine()
	if err != nil {
		return nil, err
	}
	if _, err := self.teeRoute(modelId); err != nil {
		return nil, err
	}
	endpoint := provider.Transport.Evidence
	if endpoint.Host == "" || endpoint.Path == "" {
		return nil, fmt.Errorf("%w: the policy pins no evidence endpoint", errComputeChutesProvider)
	}
	target := &url.URL{Scheme: "https", Host: endpoint.Host, Path: strings.Replace(endpoint.Path, "{model}", modelId, 1),
		RawQuery: url.Values{"nonce": []string{hex.EncodeToString(nonce)}}.Encode()}
	document, err := self.publicAnswer(ctx, target, attest.ChutesEvidenceTimeout, attest.ChutesEvidenceMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: evidence: %w", errComputeChutesProvider, err)
	}
	list := &computeChutesEvidenceList{}
	if json.Unmarshal(document, list) != nil || list.Evidence == nil {
		return nil, fmt.Errorf("%w: evidence is not Chutes' answer", errComputeChutesProvider)
	}
	entries := make([]computeChutesEvidence, 0, len(list.Evidence))
	for _, raw := range list.Evidence {
		entry := &computeChutesEvidenceEntry{}
		if json.Unmarshal(raw, entry) != nil || entry.InstanceId == nil {
			return nil, fmt.Errorf("%w: evidence has an entry without its instance id", errComputeChutesProvider)
		}
		entries = append(entries, computeChutesEvidence{instanceId: *entry.InstanceId, document: raw})
	}
	return entries, nil
}

// One of Chutes' public answers, read without URnetwork's key and with no redirect followed: refused where it is no 200,
// or longer than maxByteCount.
func (self *chutesProvider) publicAnswer(ctx context.Context, target *url.URL, timeout time.Duration, maxByteCount int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil || request.URL.Host != target.Host {
		return nil, errors.New("the endpoint does not make a request")
	}
	request.Header.Set("Accept", computeChutesListType)
	client := *self.args.HttpClient
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %d", response.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil || maxByteCount < len(document) {
		return nil, errors.New("unread or past its bound")
	}
	return document, nil
}

// Query the deployment's authenticated lookup. A missing binding or a mismatched reply
// never answers unknown, which could cause a premature release.
func (self *chutesProvider) Usage(ctx context.Context, requestId string) (*ComputeUsage, error) {
	if self.args.TeeAuthority == nil || !computePrepareTokenValid(requestId, self.settings.Tee.InvocationIdMaxByteCount) {
		return nil, fmt.Errorf("%w: no authenticated invocation lookup", errComputeChutesProvider)
	}
	usage, err := self.args.TeeAuthority.Usage(ctx, requestId)
	if err != nil || usage == nil || usage.RequestId != requestId || usage.State != ComputeUsageFinished || usage.ModelId == "" {
		return nil, fmt.Errorf("%w: usage unconfirmed", errComputeChutesProvider)
	}
	answer := *usage
	return &answer, nil
}
