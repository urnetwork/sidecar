//go:build !ios_extension && !sidecar_http

// The network's terms before a search leaves (DESIGN-COMPUTE §21.5, §21.9). The request that asks the gateway for the
// price carries the question, so the broker's refusal, which comes after it, is too late to keep the question here.
// The device therefore asks our service first, at each search and with nothing kept between them:
//
//	published  the web search clause our service publishes; none is search_off
//	accepted   by an Owner or an Admin of this network, at the version published now. None, or an older one, is
//	           terms_required, whose WebSearchTermsError carries the terms for a surface that shows them
//	open       the broker's word that it takes this network's searches (ComputeTerms.SearchOpen); no is search_off
//	device     our service shows this device no terms, since it signed in with a network key and is nobody's own, or
//	           isn't admitted: device_refused, which no later try changes
//	unread     our service didn't answer: unavailable
//
// Every search of every surface goes through WebSearchClient, the Harness's tool, MCP's, `ur web-search` and a page's
// core alike, so this is the one place that checks. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
)

// What a search asks our service before it leaves; a *ComputeClient answers it.
type WebSearchTerms interface {
	Terms(ctx context.Context) (*ComputeTerms, error)
}

// Why a search answered terms_required: the terms, for a surface that shows them to the person.
type WebSearchTermsError struct {
	Terms *ComputeTerms
}

// See error: which version waits, and who accepts it where.
func (self *WebSearchTermsError) Error() string {
	why := "this network hasn't accepted the terms for web search"
	if accepted := self.Terms.AcceptedClause(ComputeTermsClauseWebSearch); accepted != nil {
		why = fmt.Sprintf("the terms for web search changed since this network accepted version %d", accepted.Version)
	}
	return fmt.Sprintf("%s; an Owner or an Admin reads and accepts version %d in the app's compute settings or with "+
		"ur compute terms accept", why, self.Terms.WebSearchClause.Version)
}

// nil where terms let this network's searches leave now (see the file header); else the refusal, before anything left.
func webSearchTermsHold(ctx context.Context, terms WebSearchTerms) error {
	now, err := terms.Terms(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ComputeRefusalCodeOf(err) == ComputeRefusalCredentialRefused {
			return webSearchRefusal(WebSearchCodeDeviceRefused, err, "web search doesn't work from this device: it works only from a person's "+
				"own device in the network, not from one that signed in with a network key, such as a server. Don't try again here; "+
				"work without a search, or tell the person; nothing was sent")
		}
		return webSearchRefusal(WebSearchCodeUnavailable, err, "the terms for web search can't be read now; nothing was sent")
	}
	if now == nil || now.WebSearchClause == nil {
		return webSearchRefusal(WebSearchCodeSearchOff, nil, "web search isn't open yet; nothing was sent")
	}
	if !now.SearchCurrent {
		required := &WebSearchTermsError{Terms: now}
		return webSearchRefusal(WebSearchCodeTermsRequired, required, "%s; nothing was sent", required)
	}
	if !now.SearchOpen {
		return webSearchRefusal(WebSearchCodeSearchOff, nil,
			"web search isn't open for this network now, which can last a minute after its terms are accepted; nothing was sent")
	}
	return nil
}

// A Sidecar's terms: its compute client's, read at use.
type webSearchSidecarTerms struct {
	sidecar *Sidecar
}

// See WebSearchTerms.
func (self *webSearchSidecarTerms) Terms(ctx context.Context) (*ComputeTerms, error) {
	client, err := self.sidecar.ComputeClient()
	if err != nil {
		return nil, err
	}
	return client.Terms(ctx)
}
