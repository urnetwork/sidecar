//go:build !ios_extension && !sidecar_http

// The device combines a server check with its own keychain. Phones never
// resolve a name. A missing record and a replacement have separate consent.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// DNS changes, a records hint or a missed mail push wake the key checks.
func mailRecordsWake(notice PushNotice) bool {
	if notice.Topic == PushTopicDns {
		return true
	}
	if notice.Topic != PushTopicMail {
		return false
	}
	if notice.Resync {
		return true
	}
	if notice.Kind != uint32(protocol.MessageType_MAIL_HINT) {
		return false
	}
	var hint protocol.MailHint
	return proto.Unmarshal(notice.Hint, &hint) == nil && hint.GetKind() == protocol.MailHintKind_MAIL_HINT_RECORDS
}

// Capture only the current generation's workers. No network operation holds stateLock.
func (self *MailClient) mailRecordWorkers() (*SmtpDkimKeys, *MailReceiver) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var dkim *SmtpDkimKeys
	if run, ok := self.componentRun.(*mailComponentRun); ok {
		if run.smtp != nil {
			dkim = run.smtp.dkim
		}
		return dkim, run.receiver
	}
	return nil, nil
}

// Automatic recovery can restore a missing key only. An explicit request
// also carries a check that must still pass after each DNS or lock wait.
type mailRecordRepair struct {
	approval string
	allowed  func() bool
	// A send's own check, which leaves a selector posted within DkimServeHoldTimeout to the name servers.
	signing bool
}

// The background restore and first signing check never authorize substitution.
func (self *mailRecordRepair) authorized() bool {
	if self == nil {
		return false
	}
	if self.allowed == nil {
		return self.approval == ""
	}
	return self.allowed()
}

// Pin the verified role and the device that started this read. A client
// can outlive its enrollment, config follower or current mail binding.
func (self *MailClient) mailRecordAuthority(binding *MailBinding) func() bool {
	state := binding.Engine.State()
	var identity *SidecarIdentity
	var follower *SidecarConfigFollower
	if self.sidecar != nil {
		identity = self.sidecar.Identity()
		follower = self.sidecar.ConfigFollower()
	}
	return func() bool {
		if state == nil || binding.Engine.sidecarId != self.sidecarId {
			return false
		}
		if self.sidecar != nil {
			current := self.sidecar.Identity()
			if identity == nil || current == nil || current.NetworkId != self.networkId || current.SidecarId != self.sidecarId ||
				current.ClientId != identity.ClientId || current.Generation != identity.Generation ||
				follower == nil || self.sidecar.ConfigFollower() != follower {
				return false
			}
			if engine, _ := follower.StandingPolicy(); engine != binding.Engine {
				return false
			}
		}
		device := state.sidecarState(self.sidecarId)
		if device == nil || device.hardDeny(self.clock.Now().UnixMilli()) != 0 || device.tagged || device.readOnly || !state.memberAdmin(device.memberId) {
			return false
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return !self.closed && self.binding == binding && binding.Engine.State() == state
	}
}

// Whether this device reads the records as an admin now that the read is done. Each pass of the mail component binds the
// client again, most to the same repos, state and routes: a read that a pass overlapped shows an admin what they may
// see, by the authority the device holds under the new binding. An approved repair has the same second look, for api tells
// the device of the very repair it approved and that wakes a pass: it posts the device's own lost keys again, as the
// preview named them, and replaces none. A key that replaces another takes no second look: it holds to one binding from
// its read to its post, and MailRecords takes it up anew under the next.
func (self *MailClient) readsMailRecordsAsAdmin(binding *MailBinding, allowed func() bool) bool {
	if allowed() {
		return true
	}
	current, _, err := self.bound()
	if err != nil || current == binding || current.Evs != binding.Evs || current.Engine != binding.Engine || current.Api != binding.Api {
		return false
	}
	return self.mailRecordAuthority(current)()
}

// Current public key findings on this desktop. Repair never supplies a key
// or domain from the API. Only previously consented local workers can post.
func (self *MailClient) mailRecordKeys(ctx context.Context, repair *mailRecordRepair) ([]*MailRecord, error) {
	if !self.settings.Profile.MayIndex() {
		return nil, nil
	}
	dkim, receiver := self.mailRecordWorkers()
	var keys []*MailRecord
	if dkim != nil {
		var err error
		keys, err = dkim.checkRecords(ctx, repair)
		if err != nil {
			return nil, err
		}
	}
	if receiver == nil || receiver.recordLookup == nil {
		return keys, nil
	}
	status := receiver.Status()
	if !status.Serving || len(status.SpkiSha256) != sha256.Size {
		return keys, nil
	}
	network := self.networkRow()
	if network.Root == "" || network.Label == "" {
		return keys, nil
	}
	owner := "_25._tcp." + receiver.args.Host + "." + network.Label + "." + network.Root
	values, err := receiver.recordLookup(ctx, owner, DnsWatchTypeTlsa)
	if ctx.Err() != nil {
		return keys, ctx.Err()
	}
	if err != nil {
		// A name server that is down, or a load behind the other, says nothing of the key, as for a selector: the
		// page still shows what the check on the servers found.
		return keys, nil
	}
	want := dnsWatchTlsaValue(status.SpkiSha256)
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return keys, nil
		}
	}
	row := &MailRecord{Owner: owner + ".", Type: "TLSA", State: "missing", Reason: "device_key_missing", Want: want, Have: strings.Join(values, "\n")}
	if len(values) != 0 {
		row.State, row.Reason = "wrong", "device_key_changed"
		row.Replacement = mailKeyPreview(row)
	}
	if self.sidecar != nil {
		self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventMailRecords})
		if row.Replacement != "" {
			self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventDnsAlarm, DnsAlarm: SidecarDnsAlarmZoneMismatch})
		}
	}
	if repair != nil && row.Replacement == repair.approval {
		if err := receiver.postServedMailKey(ctx, status.SpkiSha256, repair); err != nil {
			return keys, err
		}
		row.State, row.Reason = "propagating", "waiting_for_dns"
	}
	return append(keys, row), nil
}

// Post exactly the served key that the approval named. A rotation, a
// withdrawn registration or a Community move invalidates the observation.
func (self *MailReceiver) postServedMailKey(ctx context.Context, expected []byte, repair *mailRecordRepair) error {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	served := func() *mailReceiverServedKey {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.listener == nil || self.communityEnded || self.served == nil || !slices.Equal(self.served.spkiSha256[:], expected) {
			return nil
		}
		return self.served
	}()
	if served == nil || !repair.authorized() {
		return ErrMailRecordsApproval
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return self.args.Publisher.PublishKeyRecord(ctx, self.args.Host, served.key, slices.Clone(served.names), nil)
}

// Bind a preview to the network and this device. A matching key on another
// device does not transfer a person's approval between the two.
func (self *MailClient) mailRecordApproval(preview string) string {
	if preview == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(self.networkId.String() + "\x00" + self.sidecarId.String() + "\x00" + preview))
	return hex.EncodeToString(digest[:])
}

// An enrolled device can lose its grant while waiting for a server reply.
// Rebuild transitions oldest first so a downgraded warning between identical
// wrong results reveals neither an extra timestamp nor the admin-only reason.
func (self *MailDomain) memberHistory() {
	self.VerifiedSince = 0
	self.Management, self.Stage, self.Hold, self.Since = "", "", "", 0
	for _, row := range self.Records {
		if row.Reason == "dmarc_weakened" {
			row.Reason = ""
		}
	}
	type target struct{ owner, rrtype string }
	lastStates := map[target]string{}
	events := make([]*MailRecordChange, 0, len(self.History))
	for _, event := range slices.Backward(self.History) {
		if event.Action == "repair" {
			events = append(events, event)
			continue
		}
		if !strings.HasPrefix(event.Action, "check.") {
			continue
		}
		if event.Action == "check.dmarc_weakened" {
			visible := *event
			visible.Action = "check.wrong"
			event = &visible
		}
		key := target{owner: event.Owner, rrtype: event.Type}
		if lastStates[key] != event.Action {
			lastStates[key] = event.Action
			events = append(events, event)
		}
	}
	slices.Reverse(events)
	self.History = events
}

// Match only local observations and explicit server copy proposals. A
// restored server may have no row for a still-held selector. Show the
// discrepancy on this device without granting any other device a fix.
func (self *MailClient) withMailRecordKeys(result *MailRecords, keys []*MailRecord, canFix bool) {
	network := self.networkRow()
	zone := network.Label + "." + network.Root
	for _, key := range keys {
		var match *MailDomain
		present := false
		for _, domain := range result.Domains {
			if domain.Kind == "custom" {
				continue
			}
			if domain.Domain == zone && domain.Kind == "label" {
				match = domain
			}
			for index, row := range domain.Records {
				if key.Owner == row.Owner && key.Type == row.Type {
					match = domain
					present = true
					domain.Records[index] = key
					break
				}
			}
			if present {
				break
			}
		}
		if match == nil && network.Label != "" && network.Root != "" && strings.HasSuffix(key.Owner, "."+zone+".") {
			match = &MailDomain{Domain: zone, Kind: "label", Prompt: "hidden", Checked: self.clock.Now().UnixMilli()}
			result.Domains = append(result.Domains, match)
		}
		if match == nil {
			continue
		}
		if !present {
			match.Records = append(match.Records, key)
		}
		// A conflicting key requires local intervention even if the server
		// last saw a good key. Ignore a transient absence while DNS settles.
		if key.Replacement != "" && (match.Prompt == "hidden" || match.Prompt == "fix") {
			if canFix {
				match.Prompt = "fix"
				key.Replacement = self.mailRecordApproval(key.Replacement)
				continue
			}
			match.Prompt = "ask_admin"
		}
		key.Replacement = ""
	}
	if !canFix {
		result.Domains = slices.DeleteFunc(result.Domains, func(domain *MailDomain) bool {
			return domain.Departed > 0
		})
	}
	fixes := []string{}
	for _, domain := range result.Domains {
		if !canFix {
			domain.memberHistory()
		}
		if !canFix && (domain.Prompt == "fix" || domain.Prompt == "another_device") {
			domain.Prompt = "ask_admin"
		}
		if domain.Prompt != "fix" {
			if domain.Prompt != "another_device" {
				domain.Device = ""
			}
			continue
		}
		owned, other := false, false
		for _, row := range domain.Records {
			if !slices.Contains([]string{"missing", "wrong", "bogus", "unreachable"}, row.State) {
				continue
			}
			proposal := fmt.Sprintf("%s %s  %s → %s", row.Owner, row.Type, row.Have, row.Want)
			if domain.Kind == "custom" {
				if !slices.Contains(result.Fixes, proposal) {
					continue
				}
			} else {
				if row.Type != "TLSA" && !strings.Contains(row.Owner, "._domainkey.") {
					continue
				}
				if !slices.Contains(keys, row) {
					other = true
					continue
				}
			}
			owned = true
			if row.Replacement == "" {
				fixes = append(fixes, proposal)
			}
		}
		if !owned && other {
			domain.Prompt = "another_device"
		} else {
			domain.Device = ""
		}
	}
	result.Fixes = fixes
	result.Preview = ""
	if len(fixes) > 0 {
		digest := sha256.Sum256([]byte(strings.Join(fixes, "\x00")))
		result.Preview = self.mailRecordApproval(hex.EncodeToString(digest[:]))
	}
}

// Reads the authenticated network without performing a repair.
func (self *MailClient) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	action := "read"
	if check {
		action = "refresh"
	}
	return self.MailRecords(ctx, &MailRecordsRequest{Action: action})
}

// The local and paired daemon paths share approval validation. A stale
// preview or changed replacement key cannot authorize a new operation.
//
// A server's check of the records hints the device, and that wakes a pass which binds the client again: one that falls
// into the milliseconds of an approved replacement ends it before its post, though nothing the person approved changed.
// It is then taken up from the start under the new binding, RecordReplaceAttemptCount times at most: the records are read
// again, and the same key must stand to be replaced, on this device, by the same person as an admin of the same network,
// over the same repos, state and routes (mailRecordsApprover). A refusal comes before any post, so one approval posts one
// key at most.
func (self *MailClient) MailRecords(ctx context.Context, request *MailRecordsRequest) (*MailRecords, error) {
	var approver *mailRecordsApprover
	for attempt := 1; ; attempt++ {
		result, takenUnder, err := self.mailRecordsUnderBinding(ctx, request, approver)
		if approver == nil {
			approver = takenUnder
		}
		if approver == nil || !errors.Is(err, ErrMailRecordsApproval) || self.settings.RecordReplaceAttemptCount <= attempt || ctx.Err() != nil ||
			!approver.boundAgain(self, takenUnder) {
			return result, err
		}
	}
}

// Whom an approved replacement was begun for, and what it was begun over. Each later attempt holds to both, whatever is
// bound by then: an approval passes to no other person, enrollment, or routes.
type mailRecordsApprover struct {
	binding  *MailBinding
	identity *SidecarIdentity
	memberId Id
}

// The person and the enrollment this device stands for under binding, nil where the state does not hold the device.
func (self *MailClient) mailRecordsApproverOf(binding *MailBinding) *mailRecordsApprover {
	state := binding.Engine.State()
	if state == nil {
		return nil
	}
	device := state.sidecarState(self.sidecarId)
	if device == nil {
		return nil
	}
	approver := &mailRecordsApprover{binding: binding, memberId: device.memberId}
	if self.sidecar != nil {
		approver.identity = self.sidecar.Identity()
	}
	return approver
}

// Whether other stands for the same person, on the same enrollment, over the same repos, state and routes.
func (self *mailRecordsApprover) same(other *mailRecordsApprover) bool {
	if other == nil || self.memberId != other.memberId || (self.identity == nil) != (other.identity == nil) ||
		self.identity != nil && !self.identity.equal(other.identity) {
		return false
	}
	return self.binding.Evs == other.binding.Evs && self.binding.Engine == other.binding.Engine && self.binding.Api == other.binding.Api
}

// Whether the binding of the attempt that takenUnder began has been replaced by one of the same approver, whose authority
// stands. An attempt that was refused under the binding that still stands is refused for good.
func (self *mailRecordsApprover) boundAgain(client *MailClient, takenUnder *mailRecordsApprover) bool {
	current, _, err := client.bound()
	return err == nil && takenUnder != nil && current != takenUnder.binding && self.same(client.mailRecordsApproverOf(current)) &&
		client.mailRecordAuthority(current)()
}

// MailRecords under the binding that stands as it begins. A replacement answers whom it was begun for, and is refused
// where that is another than approver, who began an earlier attempt of it.
func (self *MailClient) mailRecordsUnderBinding(ctx context.Context, request *MailRecordsRequest, approver *mailRecordsApprover) (result *MailRecords, takenUnder *mailRecordsApprover, err error) {
	if request == nil || !slices.Contains([]string{"read", "refresh", "check", "preview", "apply", "replace"}, request.Action) ||
		(request.Preview != "") != (request.Action == "apply" || request.Action == "replace") {
		return nil, takenUnder, ErrMailRecordsApproval
	}
	if request.Action == "replace" && !self.settings.Profile.MayIndex() {
		return nil, takenUnder, ErrMailRecordsApproval
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, takenUnder, err
	}
	api, ok := binding.Api.(mailRecordsApi)
	if !ok {
		return nil, takenUnder, ErrMailUnbound
	}
	allowed := self.mailRecordAuthority(binding)
	if request.Action == "apply" {
		shown := allowed
		allowed = func() bool { return self.readsMailRecordsAsAdmin(binding, shown) }
	}
	if request.Action == "replace" {
		takenUnder = self.mailRecordsApproverOf(binding)
		if takenUnder == nil || approver != nil && !approver.same(takenUnder) {
			return nil, nil, ErrMailRecordsApproval
		}
	}
	if request.Action == "check" {
		result, err = api.CheckMailRecords(ctx)
	} else {
		result, err = api.GetMailRecords(ctx, request.Action == "refresh")
	}
	if err != nil {
		return nil, takenUnder, err
	}
	if result == nil {
		return nil, takenUnder, ErrSidecarApiReply
	}
	keys, err := self.mailRecordKeys(ctx, nil)
	if err != nil {
		return nil, takenUnder, err
	}
	// A current server denial applies to this network, including selectors
	// recovered on this device that the server snapshot does not yet list.
	denied := slices.ContainsFunc(result.Domains, func(domain *MailDomain) bool { return domain.Prompt == "ask_admin" })
	canFix := false
	if !denied {
		switch request.Action {
		case "apply", "replace":
			canFix = allowed()
		default:
			canFix = self.readsMailRecordsAsAdmin(binding, allowed)
		}
	}
	self.withMailRecordKeys(result, keys, canFix)
	approval := ""
	switch request.Action {
	case "apply":
		if result.Preview != request.Preview || !allowed() {
			return nil, takenUnder, ErrMailRecordsApproval
		}
		if _, err := api.RepairMailRecords(ctx); err != nil {
			return nil, takenUnder, err
		}
	case "replace":
		for _, domain := range result.Domains {
			if domain.Prompt == "fix" {
				for _, row := range domain.Records {
					if row.Replacement == request.Preview {
						approval = mailKeyPreview(row)
					}
				}
			}
		}
		if approval == "" {
			return nil, takenUnder, ErrMailRecordsApproval
		}
	default:
		return result, takenUnder, nil
	}
	if !allowed() {
		return nil, takenUnder, ErrMailRecordsApproval
	}
	changed, err := self.mailRecordKeys(ctx, &mailRecordRepair{approval: approval, allowed: allowed})
	if err != nil {
		return nil, takenUnder, err
	}
	if approval != "" && !slices.ContainsFunc(changed, func(row *MailRecord) bool {
		return row.Replacement == approval && row.State == "propagating"
	}) {
		return nil, takenUnder, ErrMailRecordsApproval
	}
	for _, domain := range result.Domains {
		if domain.Prompt != "fix" {
			continue
		}
		for _, row := range domain.Records {
			if row.Replacement == self.mailRecordApproval(approval) && (approval != "" || row.State == "missing" || domain.Kind == "custom") {
				domain.Prompt = "checking"
				row.Replacement = ""
				break
			}
		}
	}
	if binding.Event != nil {
		binding.Event(SidecarEvent{Kind: SidecarEventMailRecords})
	}
	result.Preview = ""
	result.Fixes = nil
	return result, takenUnder, nil
}
