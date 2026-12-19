//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// FL-6's private release evidence is local to a single fake HTTPS service.
// The production list stays empty. Neither a harness nor a client can install
// a reader set or change its scope after construction.
package sidecar

import "context"

// Keep the approved reader pair bound to the test device and its disclosure sources.
type recordedSupportFloor struct {
	*Sidecar
	policy  *ComputePolicyStore
	notices SupportDisclosureSource
	readers supportReaderPair
}

// Freeze one test pair from a policy already verified by the hosted test
// device. Require its synthetic endpoint and exact reader text up front.
func SetRecordedSupportFloorForTest(args *SupportClientArgs, triage bool) error {
	if args == nil || args.HttpClient == nil || args.HttpClient.Transport == nil || args.Sources == nil || args.Sources.Disclosures == nil {
		return ErrSupportUnavailable
	}
	running, ok := args.Host.(*Sidecar)
	if !ok || running == nil {
		return ErrSupportUnavailable
	}
	store, ok := args.Sources.Policy.(*ComputePolicyStore)
	if !ok || store == nil {
		return ErrSupportUnavailable
	}
	line, err := store.SupportLine()
	if err != nil || line == nil || line.Host != "example.com" {
		return ErrSupportUnavailable
	}
	policy := store.Newest()
	if policy == nil {
		return ErrSupportUnavailable
	}
	notice := policy.Disclosure(SupportDisclosureId)
	readers := uint32(supportReaderPerson)
	if triage {
		readers = supportReaderTriage
	}
	if notice == nil || notice.English() == nil || notice.English().Summary != supportReaderNotice(readers) {
		return ErrSupportUnavailable
	}
	digest, err := supportReaderDigest(readers, line.scope(), notice)
	if err != nil {
		return err
	}
	pair, err := supportApprovedReaders(policy, line.scope(), notice.Version, []supportReaderPair{{readers: readers, digest: digest}})
	if err != nil {
		return err
	}
	host := &recordedSupportFloor{Sidecar: running, policy: store, notices: args.Sources.Disclosures, readers: pair}
	args.recordedReaders = host.supportAgentReaders
	args.manual = true
	return nil
}

// Drive the requester's normal outbox after the test has chosen the next
// policy. The simulated phone still uses its own ordinary event loop.
func PassRecordedSupportFloorForTest(client *SupportClient) error {
	if client == nil || client.recordedReaders == nil || client.ctx.Err() != nil {
		return ErrSupportUnavailable
	}
	select {
	case <-client.runDone:
		return client.pass()
	default:
		return ErrSupportUnavailable
	}
}

// As in the release, no exact pair means no agent send under a floor.
// A rotated policy must match the original evidence on every retry.
func (self *recordedSupportFloor) supportAgentReaders(ctx context.Context, scope string, version uint32) (supportReaderPair, error) {
	identity := self.Identity()
	if identity == nil {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	rule, err := self.McpModelFloor(ctx, identity.NetworkId)
	if err != nil || rule == "" {
		return supportReaderPair{}, err
	}
	line, err := self.policy.SupportLine()
	if err != nil || line == nil || line.scope() != scope || supportDisclosure(self.notices).approvedVersion() != version {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	return supportApprovedReaders(self.policy.Newest(), scope, version, []supportReaderPair{self.readers})
}
