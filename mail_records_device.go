//go:build !ios_extension && !sidecar_http

// The device combines a server check with its own keychain. Phones never
// resolve a name. A missing record and a replacement have separate consent.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// Current public key findings on this desktop. Repair never supplies a key
// or domain from the API. Only previously consented local workers can post.
func (self *MailClient) mailRecordKeys(ctx context.Context, repair bool, approval string) ([]*MailRecord, error) {
	if self.settings.Profile.ForegroundOnly() {
		return nil, nil
	}
	dkim, receiver := self.mailRecordWorkers()
	var keys []*MailRecord
	if dkim != nil {
		var err error
		keys, err = dkim.checkRecords(ctx, repair, approval)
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
	if err != nil {
		return keys, err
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
	if repair && row.Replacement == approval {
		if err := receiver.postServedMailKey(ctx, status.SpkiSha256); err != nil {
			return keys, err
		}
		row.State, row.Reason = "propagating", "waiting_for_dns"
	}
	return append(keys, row), nil
}

// Post exactly the served key that the approval named. A rotation, a
// withdrawn registration or a Community move invalidates the observation.
func (self *MailReceiver) postServedMailKey(ctx context.Context, expected []byte) error {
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
	if served == nil {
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

// Match only local observations and explicit server copy proposals. A
// restored server may have no row for a still-held selector. Show the
// discrepancy on this device without granting any other device a fix.
func (self *MailClient) withMailRecordKeys(result *MailRecords, keys []*MailRecord) {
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
		if key.Replacement != "" && match.Prompt != "ask_admin" && match.Prompt != "ours" {
			match.Prompt = "fix"
			key.Replacement = self.mailRecordApproval(key.Replacement)
		} else {
			key.Replacement = ""
		}
	}
	fixes := []string{}
	for _, domain := range result.Domains {
		if domain.Prompt != "fix" {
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
func (self *MailClient) MailRecords(ctx context.Context, request *MailRecordsRequest) (*MailRecords, error) {
	if request == nil || !slices.Contains([]string{"read", "refresh", "check", "preview", "apply", "replace"}, request.Action) ||
		(request.Preview != "") != (request.Action == "apply" || request.Action == "replace") {
		return nil, ErrMailRecordsApproval
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	api, ok := binding.Api.(mailRecordsApi)
	if !ok {
		return nil, ErrMailUnbound
	}
	var result *MailRecords
	if request.Action == "check" {
		result, err = api.CheckMailRecords(ctx)
	} else {
		result, err = api.GetMailRecords(ctx, request.Action == "refresh")
	}
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, ErrSidecarApiReply
	}
	keys, err := self.mailRecordKeys(ctx, false, "")
	if err != nil {
		return nil, err
	}
	self.withMailRecordKeys(result, keys)
	approval := ""
	switch request.Action {
	case "apply":
		if result.Preview != request.Preview {
			return nil, ErrMailRecordsApproval
		}
		if _, err := api.RepairMailRecords(ctx); err != nil {
			return nil, err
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
			return nil, ErrMailRecordsApproval
		}
	default:
		return result, nil
	}
	changed, err := self.mailRecordKeys(ctx, true, approval)
	if err != nil {
		return nil, err
	}
	if approval != "" && !slices.ContainsFunc(changed, func(row *MailRecord) bool {
		return row.Replacement == approval && row.State == "propagating"
	}) {
		return nil, ErrMailRecordsApproval
	}
	for _, domain := range result.Domains {
		if domain.Prompt != "fix" {
			continue
		}
		for _, row := range domain.Records {
			if row.Replacement == self.mailRecordApproval(approval) && (approval != "" || row.State == "missing" || domain.Kind == "custom") {
				domain.Prompt = "checking"
				break
			}
		}
	}
	if binding.Event != nil {
		binding.Event(SidecarEvent{Kind: SidecarEventMailRecords})
	}
	result.Preview = ""
	result.Fixes = nil
	return result, nil
}
