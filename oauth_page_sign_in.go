//go:build !ios_extension && !sidecar_http

// Signing in to a connected service on ur.io (DESIGN-COMPUTE §25.5; owner decision 1593). A person who has nothing but a
// browser connects a service there, as in an app:
//
//	client    a client of the definition's own for the page (ServicePlatformPage), whose redirect is a page of the key
//	          origin, https://<host>/cb/<id>. Only of a service whose tokens hold for every device (per_client): a value is
//	          sealed to no platform of the page's own (oauth_seal.go), so one that differs by platform is an app's to connect
//	answer    in the address's fragment where the issuer's metadata offers it, so that it reaches no server. Else in the
//	          query: the key origin's server is asked for that address and writes none of it down, and a code is worth
//	          nothing without the verifier, which never leaves the Worker
//	tab       the provider's page is a link that the person opens in a tab of its own. The return page takes the answer out
//	          of its address before anything else and gives it to the one Worker whose sign-in has that state
//	yes       ur.io's page sees the sign-in's address, state and all, so a script there could have another account's answer
//	          sent back. Before anything is saved the person confirms, with their passkey in the key origin's own sheet, the
//	          service, the account that the ID token names and the features (confirmOnPage)
//	held      as every credential of the page: sealed to the member's own standing device alone (oauth_page_service.go)
//
// Functions here are safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

const (
	connectResponseModesSupported = "response_modes_supported"
	connectResponseModeFragment   = "fragment"
)

// The words and lines of a connection's save, beside harness_save_facts.go's.
const (
	HarnessSaveWordServiceConnected = "service_connected"
	// A connection that stands already: a feature more, connected again, or replaced.
	HarnessSaveWordServiceAgain = "service_again"
	// What agents may do with it, by the definition's name of the feature.
	HarnessSaveFactServiceFeature = "service_feature"
)

// A page client's own rules, beside those of every client.
func (self *ServiceDefinition) checkPageClient(client *ServiceDefinitionClient, settings *OauthSettings) error {
	redirect := client.Redirect
	switch {
	case self.Own():
		return serviceDefinitionRefusal("a person's own definition with a client other than desktop's")
	case self.Binding != ServiceBindingPerClient:
		return serviceDefinitionRefusal("a page client of a service whose tokens differ by platform")
	case redirect.Kind != ServiceRedirectPageReturn || redirect.Path != serviceRedirectPathPrefix+self.Id || redirect.Scheme != "" ||
		!serviceHostName(redirect.Host, settings):
		return serviceDefinitionRefusal("a page client whose redirect is not an https host's /cb/<id>")
	}
	return nil
}

// Whether a sign-in to definition can begin on a device of platform: it has a client for it, and on ur.io's page the service
// isn't one that is only reached from the device's own address, which a page has none of (oauth_egress_direct_js.go).
func connectionStartsOn(definition *ServiceDefinition, platform DeviceSealPlatform) bool {
	return connectionClientFor(definition, platform) != nil && (platform != DeviceSealPlatformPage || definition.Egress != AclComputeEgressDirect)
}

// Whether the sign-in asks for its answer in the address's fragment.
func (self *ConnectFlow) answersInFragment() bool {
	return self.client.Redirect.Kind == ServiceRedirectPageReturn && slices.Contains(self.responseModes, connectResponseModeFragment)
}

// What the passkey is over, beside the lines: each value that is saved after it but the credentials.
type connectPageContent struct {
	Purpose   ConnectPurpose `json:"purpose"`
	RepoId    *Id            `json:"repo_id,omitempty"`
	ServiceId string         `json:"service_id"`
	ClientId  string         `json:"client_id"`
	Issuer    string         `json:"issuer"`
	Subject   string         `json:"subject"`
	Account   string         `json:"account"`
	Features  []string       `json:"features"`
	Scopes    []string       `json:"scopes"`
}

// Has the person confirm what a sign-in on ur.io came back with, before anything of it is saved. An app and ur have the
// person's yes to this very sign-in, whose answer only they get.
func (self *ConnectFlow) confirmOnPage(ctx context.Context, answer *connectTokenAnswer, identity *connectIdentity) error {
	if self.me.Platform != DeviceSealPlatformPage {
		return nil
	}
	if self.connector.confirmSave == nil {
		return ErrConnectRefused
	}
	word, text := HarnessSaveWordServiceConnected, "a service is connected for your agents"
	content := &connectPageContent{
		Purpose: self.purpose, ServiceId: self.definition.Id, ClientId: self.client.ClientId, Issuer: identity.iss, Subject: identity.subject,
		Features: self.features, Scopes: answer.scopes,
	}
	if self.existing != nil {
		word, text = HarnessSaveWordServiceAgain, "a connected service is signed in to again"
		content.RepoId = &self.existing.RepoId
	}
	if identity.account != nil {
		content.Account = identity.account.Name
	}
	encoded, err := json.Marshal(content)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	features := []string{}
	for _, feature := range self.definition.Features {
		// in the words that the network's policy signs, as the page that asked had them
		if slices.Contains(self.features, feature.Name) && self.definition.FeatureOn(feature.Name, answer.scopes) {
			features = append(features, serviceFeatureWords(feature))
		}
	}
	return self.connector.confirmSave(ctx, &harnessSaving{
		save: HarnessSaveConnection, content: encoded,
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.part(word, text).name(ApprovalLineService, self.definition.Name)
			if content.Account == "" {
				facts.unread(ApprovalLineAccount)
			} else {
				facts.name(ApprovalLineAccount, content.Account)
			}
			if len(features) != 0 {
				facts.names(HarnessSaveFactServiceFeature, features)
			}
		}),
	})
}

// Asks the person for saving where a browser runs this.
func (self *Sidecar) connectConfirmSave(ctx context.Context, saving *harnessSaving) error {
	gate, err := self.openHarnessSave(saving)
	if err != nil {
		return err
	}
	return gate.confirm(ctx, Id{})
}
