//go:build linux && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The hosted private plan-review fixture uses the enrolled device's real
// plan store and checks. The only HTTP transport is the synthetic issuer's.
package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// The shared loopback listener and its private TLS roots.
type ReviewPlanIssuerForTest interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	RootCAs() *x509.CertPool
	RegistrationEndpoint() string
}

// Refuse any destination outside the two issuers and their fixture APIs,
// including a redirect or another address in an otherwise signed policy.
type planReviewFixtureExit struct {
	provider string
	register string
	person   string
	local    http.RoundTripper
}

// The fixture transport resolves registered names only to its own listener.
func (self *planReviewFixtureExit) RoundTrip(request *http.Request) (*http.Response, error) {
	host := request.URL.Host
	if request.URL.Scheme != "https" || request.URL.User != nil || request.Host != "" && request.Host != host ||
		(host != "auth."+self.provider+".plan.example" && host != "api."+self.provider+".plan.example") {
		return nil, ErrPlanSigninDark
	}
	// The fake browser client binds a registration to its synthetic person.
	if self.provider == PlanIdChatGpt && request.URL.String() == self.register {
		if request.Body == nil || request.Method != http.MethodPost {
			return nil, ErrPlanSigninDark
		}
		body, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		form, err := url.ParseQuery(string(body))
		if err != nil || form.Has("person") || form.Get("client_name") != "Test Client" || form.Get("client_id") != "synthetic-browser-registration" {
			return nil, ErrPlanSigninDark
		}
		form.Set("person", self.person)
		encoded := form.Encode()
		request = request.Clone(request.Context())
		request.Body = io.NopCloser(strings.NewReader(encoded))
		request.ContentLength = int64(len(encoded))
	}
	return self.local.RoundTrip(request)
}

// Add the two signed fixture plans to a newly installed, test-owned router
// before the first catalog read. No shared configuration or global changes.
func (self *EnrolledDirectInferTest) ReviewPlansForTest(local ReviewPlanIssuerForTest, person string) (*PlanSignin, error) {
	router, ok := self.Router.(*inferRouter)
	device := self.device
	if !ok || device == nil || local == nil || local.RootCAs() == nil || person == "" || local.RegistrationEndpoint() == "" ||
		router.remotePaths == nil || router.remotePaths.paths[InferCatalogKindPlan] != nil {
		return nil, ErrPlanSigninDark
	}
	checker, ok := router.checker.(*inferSourceChecker)
	if !ok || checker == nil {
		return nil, ErrPlanSigninDark
	}
	active, err := device.InferRouter()
	if err != nil || active != router {
		return nil, ErrPlanSigninDark
	}
	store, err := device.PlanStore()
	if err != nil {
		return nil, err
	}
	notes := func() (SidecarStore, error) {
		return device.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
	}
	transport := &http.Transport{DialContext: local.DialContext, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: local.RootCAs(), MinVersion: tls.VersionTLS12}}
	httpSource := func(ctx context.Context, id string, egress ModelEgress) (*http.Client, error) {
		if ctx.Err() != nil || !planLoginIdKnown(id) || egress != ModelEgressDevice {
			return nil, ErrPlanSigninDark
		}
		return &http.Client{Transport: &planReviewFixtureExit{provider: id, local: transport, register: local.RegistrationEndpoint(), person: person}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
	}
	client, err := device.ConnectionClient()
	if err != nil {
		return nil, err
	}
	renewal, err := newPlanRenewer(&planRenewerArgs{
		Store: store, Notes: notes, Watch: client.watch, Http: httpSource, Choice: device.modelPlanChoice, Clock: device.clock,
	})
	if err != nil {
		return nil, err
	}
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	signin, err := newPlanSignin(&planSigninArgs{
		Store: store, Settings: settings, Clock: device.clock, Http: httpSource, Notes: notes,
		ApprovalCapable: device.connectApprovalCapable,
		Disclosures:     func() (PlanConnectDisclosure, error) { return device.PlanDisclosureCheck() },
	})
	if err != nil {
		return nil, err
	}
	path := &planPath{settings: settings, infer: router.settings, clock: device.clock, checker: checker,
		store: device.PlanStore, http: httpSource, tokens: func() (PlanTokenSource, error) { return renewal, nil }}
	signin.signedIn = path.signedIn
	router.remotePaths.paths[InferCatalogKindPlan] = path
	return signin, nil
}
