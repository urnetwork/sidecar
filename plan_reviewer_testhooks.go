//go:build linux && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The hosted private plan-review fixture uses the enrolled device's real
// plan store and checks. The only HTTP transport is the synthetic issuer's.
package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
)

// The shared loopback listener and its private TLS roots.
type ReviewPlanIssuerForTest interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	RootCAs() *x509.CertPool
}

// Refuse any destination outside the two issuers and their fixture APIs,
// including a redirect or another address in an otherwise signed policy.
type planReviewFixtureExit struct {
	provider string
	local    http.RoundTripper
}

// The fixture transport resolves registered names only to its own listener.
func (self *planReviewFixtureExit) RoundTrip(request *http.Request) (*http.Response, error) {
	host := request.URL.Host
	if request.URL.Scheme != "https" || request.URL.User != nil || request.Host != "" && request.Host != host ||
		(host != "auth."+self.provider+".plan.example" && host != "api."+self.provider+".plan.example") {
		return nil, ErrPlanSigninRefused
	}
	return self.local.RoundTrip(request)
}

// Add the two signed fixture plans to a newly installed, test-owned router
// before the first catalog read. No shared configuration or global changes.
func (self *EnrolledDirectInferTest) ReviewPlansForTest(local ReviewPlanIssuerForTest) (*PlanSignin, error) {
	router, ok := self.Router.(*inferRouter)
	device := self.device
	if !ok || device == nil || local == nil || local.RootCAs() == nil || router.remotePaths == nil {
		return nil, ErrPlanSigninRefused
	}
	// the enrolled test router comes with the device's own plan path, which this takes the place of, once: only that one
	// asks the device whether it is a page
	if standing := router.remotePaths.paths[InferCatalogKindPlan]; standing != nil {
		if own, ok := standing.(*planPath); !ok || own.page == nil {
			return nil, ErrPlanSigninRefused
		}
	}
	checker, ok := router.checker.(*inferSourceChecker)
	if !ok || checker == nil {
		return nil, ErrPlanSigninRefused
	}
	active, err := device.InferRouter()
	if err != nil || active != router {
		return nil, ErrPlanSigninRefused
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
			return nil, ErrPlanSigninRefused
		}
		return &http.Client{Transport: &planReviewFixtureExit{provider: id, local: transport}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
	}
	renewal, err := newPlanRenewer(&planRenewerArgs{
		Store: store, Notes: notes, Http: httpSource, Choice: device.modelPlanChoice, Clock: device.clock,
	})
	if err != nil {
		return nil, err
	}
	settings := DefaultPlanSettings()
	signin, err := newPlanSignin(&planSigninArgs{
		Store: store, Settings: settings, Clock: device.clock, Http: httpSource,
		ApprovalCapable: device.connectApprovalCapable,
		Disclosures:     func() (PlanConnectDisclosure, error) { return device.PlanDisclosureCheck() },
	})
	if err != nil {
		return nil, err
	}
	path := &planPath{settings: settings, infer: router.settings, clock: device.clock, checker: checker,
		store: device.PlanStore, http: httpSource, tokens: func() (PlanTokenSource, error) { return renewal, nil }, life: device.ctx}
	signin.signedIn = path.signedIn
	router.remotePaths.paths[InferCatalogKindPlan] = path
	return signin, nil
}
