//go:build !ios_extension && !sidecar_http

// The signing gate checks the key a recipient will see against the public
// half of this device's own private key. A published database row alone
// cannot prove the selector survived a restore or a zone change.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// The authority for hosted names, never the public recursive resolver.
type mailKeyLookup func(context.Context, string, uint16) ([]string, error)

// No name server of the zone gave any answer. checked holds the records a DNSSEC-validated DoH answer gave instead,
// which count only where they show the key looked for.
type mailAuthoritySilentError struct {
	checked []string
}

// As a lookup with no answer.
func (self *mailAuthoritySilentError) Error() string {
	return ErrMailUnbound.Error()
}

// So that errors.Is takes it for ErrMailUnbound, as its message does.
func (self *mailAuthoritySilentError) Unwrap() error {
	return ErrMailUnbound
}

// A reproducible display hash binds approval to one exact before/after pair.
func mailKeyPreview(row *MailRecord) string {
	digest := sha256.Sum256([]byte(strings.Join([]string{row.Owner, row.Type, row.Have, row.Want}, "\x00")))
	return hex.EncodeToString(digest[:])
}

// A custom domain's own signed selector is either scoped under ur, or at
// its legacy owner. Never fall back from a positive, conflicting answer.
func (self *SmtpDkimKeys) customAnswer(ctx context.Context, answers *SmtpDkimDomainAnswers, record *smtpDkimRecord) (string, []string, error) {
	if answers.Doh == nil {
		return "", nil, ErrSmtpDkimSelectorUnanswered
	}
	for _, selector := range []string{record.Selector + smtpDkimDelegatedSuffix, record.Selector} {
		name := SmtpDkimKeyName(selector, record.Domain)
		answer, ok := smtpDohLookup(ctx, answers.Doh, self.clock, self.settings.DkimAnswerLookupTimeout, dnsmessage.TypeTXT, name)
		if !ok {
			return "", nil, ErrSmtpDkimSelectorUnanswered
		}
		if !answer.exists || len(answer.resources) == 0 {
			continue
		}
		var records []string
		for _, resource := range answer.resources {
			txt, ok := resource.Body.(*dnsmessage.TXTResource)
			if !ok {
				return "", nil, ErrSmtpDkimSelectorUnanswered
			}
			records = append(records, strings.Join(txt.TXT, ""))
		}
		return selector, records, nil
	}
	return record.Selector + smtpDkimDelegatedSuffix, nil, nil
}

// Report only a hosted selector under the network itself to the public
// zone watch. A burner is never a public resolver question. A delegated
// domain stores the selector at the network, behind its public CNAME.
func (self *SmtpDkimKeys) postWithPublishLock(ctx context.Context, args *SmtpDkimKeysArgs) error {
	if _, err := self.publisher.SmtpDkimKeys(ctx, args); err != nil {
		return err
	}
	for _, row := range args.Publish {
		self.unservedPostTimes[row.Selector] = self.clock.Now()
	}
	answers := self.domainAnswers()
	if answers == nil || answers.watch == nil || answers.zone == "" {
		return nil
	}
	for _, row := range args.Publish {
		if row.Domain == answers.zone || self.awaitsAnswer(row.Domain) {
			answers.watch(SmtpDkimKeyName(row.Selector, answers.zone), "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(row.PublicKey))
		}
	}
	for _, row := range args.Retire {
		if row.Domain == answers.zone || self.awaitsAnswer(row.Domain) {
			answers.watch(SmtpDkimKeyName(row.Selector, answers.zone), "")
		}
	}
	return nil
}

// The selectors this device retired and still holds, newest first, for the post that puts lost back. A server restored
// from an older dump publishes them again, and only their device knows that they ended. A server that has them retired
// takes the repeat as done.
func (self *SmtpDkimKeys) retiredWithPublishLock(lost string) ([]*SmtpDkimKeyRetire, error) {
	records, err := self.loadWithPublishLock()
	if err != nil {
		return nil, err
	}
	var retired []*smtpDkimRecord
	for _, record := range records {
		if record.Selector != lost && record.State == smtpDkimStateRetired {
			retired = append(retired, record)
		}
	}
	slices.SortFunc(retired, func(a, b *smtpDkimRecord) int {
		return cmp.Or(cmp.Compare(b.RetireTimeMs, a.RetireTimeMs), strings.Compare(a.Selector, b.Selector))
	})
	var retire []*SmtpDkimKeyRetire
	for _, record := range retired {
		retire = append(retire, &SmtpDkimKeyRetire{Selector: record.Selector, Domain: record.Domain})
	}
	return retire, nil
}

// Reads one selector under publishLock. A different key must be explicitly
// approved on this device, even when the operator requests a restore.
func (self *SmtpDkimKeys) checkWithPublishLock(ctx context.Context, record *smtpDkimRecord, repair *mailRecordRepair) (string, *MailRecord, error) {
	a := self.domainAnswers()
	if a == nil || a.authority == nil {
		return record.Selector, nil, nil
	}
	selector := record.Selector
	var values []string
	var err error
	custom := self.awaitsAnswer(record.Domain)
	domain := record.Domain
	if custom && a.zone != "" {
		domain = a.zone
	}
	if !custom || a.zone != "" {
		values, err = a.authority(ctx, SmtpDkimKeyName(selector, domain), uint16(dnsmessage.TypeTXT))
		var silent *mailAuthoritySilentError
		if errors.As(err, &silent) && len(silent.checked) == 1 && SmtpDkimKeyRecordHolds(silent.checked[0], record.PublicKey) {
			values, err = silent.checked, nil
		}
		if len(values) == 1 && values[0] == mailZoneWildcardTxt {
			values = nil
		}
	}
	// Check a custom domain's delegated selector only after its hosted
	// target is right. An external CNAME is the domain admin's to change.
	external := custom && (a.zone == "" || err == nil && len(values) == 1 && SmtpDkimKeyRecordHolds(values[0], record.PublicKey))
	if external {
		domain = record.Domain
		selector, values, err = self.customAnswer(ctx, a, record)
	}
	if err != nil {
		if !external && errors.Is(err, ErrMailRecordsApproval) {
			// one name server loaded the row before the other
			return "", nil, ErrSmtpDkimSelectorUnserved
		}
		return "", nil, ErrSmtpDkimSelectorUnanswered
	}
	if len(values) == 1 && SmtpDkimKeyRecordHolds(values[0], record.PublicKey) {
		delete(self.unservedPostTimes, record.Selector)
		return selector, nil, nil
	}
	slices.Sort(values)
	row := &MailRecord{
		Owner: SmtpDkimKeyName(selector, domain) + ".", Type: "TXT", State: "missing", Reason: "device_key_missing",
		Want: "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(record.PublicKey), Have: strings.Join(values, "\n"),
	}
	if len(values) > 0 {
		row.State, row.Reason = "wrong", "device_key_changed"
		row.Replacement = mailKeyPreview(row)
	}
	if a.event != nil {
		a.event(SidecarEvent{Kind: SidecarEventMailRecords})
		if row.Replacement != "" {
			a.event(SidecarEvent{Kind: SidecarEventDnsAlarm, DnsAlarm: SidecarDnsAlarmZoneMismatch})
		}
	}
	if external {
		return "", nil, ErrSmtpDkimSelectorUnanswered
	}
	if repair != nil && repair.approval == row.Replacement && ctx.Err() == nil {
		if !repair.authorized() {
			return "", row, ErrMailRecordsApproval
		}
		if postTime, posted := self.unservedPostTimes[record.Selector]; posted && repair.signing && self.clock.Now().Sub(postTime) < self.settings.DkimServeHoldTimeout {
			row.State, row.Reason = "propagating", "waiting_for_dns"
			return "", row, ErrSmtpDkimSelectorUnserved
		}
		retire, err := self.retiredWithPublishLock(record.Selector)
		if err != nil {
			return "", row, err
		}
		// what the publish's own call has no room for goes first: once the selector is served no post names them again,
		// and one that fails here has the next post begin anew
		beside := min(len(retire), max(0, self.settings.DkimRepostRetireMaxCount))
		for batch := range slices.Chunk(retire[beside:], max(1, self.settings.DkimRetireMaxCount)) {
			if err := self.postWithPublishLock(ctx, &SmtpDkimKeysArgs{Retire: batch}); err != nil {
				return "", row, err
			}
		}
		err = self.postWithPublishLock(ctx, &SmtpDkimKeysArgs{Publish: []*SmtpDkimKeyPublish{{
			Selector: record.Selector, Domain: record.Domain, PublicKey: slices.Clone(record.PublicKey),
		}}, Retire: retire[:beside]})
		if err != nil {
			return "", row, err
		}
		row.State, row.Reason = "propagating", "waiting_for_dns"
		return "", row, ErrSmtpDkimSelectorUnserved
	}
	return "", row, ErrSmtpDkimSelectorUnanswered
}

// Every signing path, including a rotation failure falling back to the old
// key, rechecks service. The keychain and the published row keep the raw selector; the preamble and both signatures
// carry the name the domain answers (Z5).
func (self *SmtpDkimKeys) checkedPinWithPublishLock(ctx context.Context, record *smtpDkimRecord) (*SmtpDkimSelector, error) {
	selector, _, err := self.checkWithPublishLock(ctx, record, &mailRecordRepair{signing: true})
	if err != nil {
		return nil, err
	}
	held := self.pinWithPublishLock(record)
	held.signingSelector = selector
	return held, nil
}

// Reads the device's active and waiting selectors without ever exposing a private key.
func (self *SmtpDkimKeys) checkRecords(ctx context.Context, repair *mailRecordRepair) ([]*MailRecord, error) {
	self.publishLock.Lock()
	defer self.publishLock.Unlock()
	records, err := self.loadWithPublishLock()
	if err != nil {
		return nil, err
	}
	var rows []*MailRecord
	for _, record := range records {
		if record.State != smtpDkimStatePublished && record.State != smtpDkimStateAwaiting {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, row, err := self.checkWithPublishLock(ctx, record, repair)
		if err != nil && !errors.Is(err, ErrSmtpDkimSelectorUnanswered) {
			return nil, err
		}
		if row != nil {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b *MailRecord) int { return strings.Compare(a.Owner, b.Owner) })
	return rows, nil
}
