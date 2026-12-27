//go:build !ios_extension && !sidecar_http

// The support client as a Sidecar's compute component (DESIGN-COMPUTE §28.4, compute_sidecar.go): constructed as the
// Sidecar starts, on its local store's support directory and its host's support log, and closed as it ends. Of its
// sources beyond the Sidecar (support_sources.go), the policy's support line is the attest component's store's, read
// at each use (attest_policy_support.go), and the disclosure's state CTRUST's acknowledgments (disclosure_check.go), so
// a message waits for support:urnetwork's current version. The network's settings come from its verified compute block
// (support_sources_compute.go), and the token the Sidecar's exchange mints for the feedback audience, its resource the
// support line's host (support_token.go). Sidecar.SecretMatcher already reads compute custody at each send. The release switch
// SupportSettings.ServiceEnabled, off, keeps message submission and the push topic disabled (§28.21).

package sidecar

// The component's name.
const supportComponentName = "support"

// The store's directory and sealing class for the support client's state.
const supportStoreName = "support"

// Registers the support client, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(supportComponentName, newSidecarSupportClient, func(client *SupportClient) {
		client.Close()
		if client.stopNotices != nil {
			client.stopNotices()
		}
	})
}

// The client on sidecar: its local store's support directory, read at each use since a Sidecar enrolls after it starts,
// its settings and its host's support log, and its part of each client generation, which holds the support push topic
// (support_push_topic.go).
func newSidecarSupportClient(sidecar *Sidecar) (*SupportClient, error) {
	supportLog, _ := sidecar.settings.SupportLog.(*SupportLog)
	if page, ok := sidecar.settings.SupportLog.(memberPageSupportWriter); ok {
		// a page's: what it hands to components still only writes (support_log_member_page.go)
		supportLog = page.ring
	}
	policy := &computePolicySupportSource{sidecar: sidecar}
	tokens := newSidecarSupportTokenSource(sidecar, policy)
	tokens.permitted = sidecar.supportScopesOfOwnLog
	agreement := newSidecarSupportAgreement(sidecar)
	client, err := NewSupportClient(&SupportClientArgs{
		Host:     sidecar,
		Settings: sidecar.settings.Support,
		Log:      supportLog,
		Store: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(supportStoreName, supportStoreName)
		},
		Clock: sidecar.settings.Clock,
		// nil, so the client's own transport, but where a test stands a workspace in (support_component_testhooks.go)
		HttpClient: supportServiceClient(),
		BundleHost: &SupportLogBundleHost{Version: Version},
		Sources: &SupportSources{
			Policy: policy,
			// CTRUST's acknowledgments of support:urnetwork (disclosure_check.go)
			Disclosures: &computeDisclosureSupportSource{sidecar: sidecar},
			Network:     &computeNetworkSupportSource{sidecar: sidecar},
			// the person's switches, one key for all of their devices (support_sources_person.go)
			Person: &memberSupportPersonSource{sidecar: sidecar},
			// their grants of automatic reports, beside them (support_sources_auto.go)
			Auto: &memberSupportAutoSource{sidecar: sidecar},
			// the network's grant of its indexer enclave's, in the compute block (support_sources_indexer.go)
			Indexer: &networkSupportIndexerSource{sidecar: sidecar},
			// the feedback audience's token from this Sidecar's exchange, for the line's host (SUP-M13-08)
			Tokens: tokens,
			// a device that uses no remote compute learns the line from the first turn to support on
			WantPolicy: func() {
				if gate, err := sidecar.ComputePolicyGate(); err == nil {
					gate.Want()
				}
			},
			Agreed: agreement.stands,
		},
	})
	if err != nil {
		return nil, err
	}
	if client.settings.ServiceEnabled {
		// what support did to an agent's item, in the agent's inbox (agents_support.go)
		client.stopNotices = SupportNotices(sidecar.AgentsClient, client, client.settings.NoticeQueueMaxCount)
	}
	// listed as AddComponent lists one, without its wake, as the compute client's is: the client constructs before the
	// run loop's first pass, which attaches every listed component (compute_sidecar.go). It holds the topic once the
	// client asks for events. With the release's switch off the topic stays dark with the rest of the skill
	leg, ok := sidecar.leg.(*sidecarConnectLeg)
	if !ok || !client.settings.ServiceEnabled {
		// no client generations, so no push, or no skill: the loop's interval reads where anything does
		return client, nil
	}
	if err := leg.addComponent(&supportHintComponent{client: client}); err != nil && sidecar.log.V(1).Enabled() {
		sidecar.log.Infof("[support]the support topic is not subscribed: %s", err)
	}
	return client, nil
}

// This Sidecar's support client, or why it has none.
func (self *Sidecar) Support() (*SupportClient, error) {
	return sidecarComputeComponent[SupportClient](self, supportComponentName)
}
