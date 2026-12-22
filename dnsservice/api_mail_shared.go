// The monitors' word on the mail names every network shares (§15.9.1's D-MAILDNS-4 and the prompt's ours):
//
//   - POST /dns/internal/mail-shared-report {root, source, fault}: after each hourly check of the root's and the
//     platform's mail names, the site monitor reports source site and the outside monitor source outside, each by its
//     own bearer and no other source, as canary-report's are. fault is true while a shared name that a network's mail
//     rests on fails past the monitor's two-failure rule. api shows each network with mail on "We're fixing a problem
//     on our side." from it, and never a repair. Not zone data, so writes: false leaves it be.
//
// Neither the name that fails nor a sender is in the report: the page and the monitor's own log have them.

package dnsservice

import (
	"context"
	"net/http"
)

// The route (plan-DNS-internal-route-credential's prefix).
const DnsMailSharedReportPath = DnsInternalPathPrefix + "mail-shared-report"

// Where a monitor's word on the shared mail names is kept for api. Safe for concurrent use.
type DnsMailSharedStore interface {
	PutMailShared(ctx context.Context, root string, source string, fault bool) error
}

// The body of POST mail-shared-report.
type DnsMailSharedReport struct {
	// May be left out with one root.
	Root string `json:"root,omitempty"`
	// DnsCanarySourceSite or DnsCanarySourceOutside, as the bearer's class says.
	Source string `json:"source"`
	// Required: a body that leaves it out says nothing, and is refused.
	Fault *bool `json:"fault"`
}

func (self *DnsApi) mailSharedRoutes() []*dnsApiRoute {
	return []*dnsApiRoute{
		{method: http.MethodPost, path: DnsMailSharedReportPath, class: DnsCallerMonitor, alsoClass: DnsCallerMonitorOutside, serve: self.serveMailSharedReport},
	}
}

func (self *DnsApi) serveMailSharedReport(writer http.ResponseWriter, request *http.Request) {
	// the guard took either class; the source must be the one this bearer's class reports
	class, _ := self.deps.Auth.Authenticate(request)
	report := &DnsMailSharedReport{}
	if !dnsReadCanaryBody(writer, request, report) {
		return
	}
	root, ok := self.challengeRoot(report.Root)
	wantSource := DnsCanarySourceSite
	if class == DnsCallerMonitorOutside {
		wantSource = DnsCanarySourceOutside
	}
	if !ok || report.Source != wantSource || report.Fault == nil {
		http.Error(writer, "bad request", http.StatusBadRequest)
		return
	}
	if self.deps.MailShared == nil {
		self.canaryUnavailable(writer)
		return
	}
	if err := self.deps.MailShared.PutMailShared(request.Context(), root, report.Source, *report.Fault); err != nil {
		self.log.Errorf("[dns]the shared mail names' report was not kept: %v", err)
		dnsStoreUnavailable(writer)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}
