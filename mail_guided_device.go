//go:build !ios_extension && !sidecar_http

// A guided change is an on-device suggestion. The app can copy one
// reviewed result. Nothing here edits DNS or opts a customer into management.
package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"
)

// Expose only the next enforcement level. Require an unambiguous policy,
// keep strict alignment and change only the value of the p tag.
func (self *MailGuidedSettings) proposal(records *MailRecords, domain string, now time.Time) *GuidedMailPolicy {
	if records == nil || self.RecordAge <= 0 {
		return nil
	}
	var selected *MailDomain
	for _, entry := range records.Domains {
		if entry == nil || entry.Prompt == "ask_admin" {
			return nil
		}
		if strings.TrimSuffix(entry.Domain, ".") != domain {
			continue
		}
		if selected != nil || entry.Kind != "custom" || entry.Departed != 0 || entry.Management != "" || entry.Stage != "" ||
			entry.Hold != "" || entry.Since != 0 || entry.Prompt != "hidden" || entry.Checked <= 0 {
			return nil
		}
		age := now.Sub(time.UnixMilli(entry.Checked))
		if age < 0 || age > self.RecordAge {
			return nil
		}
		selected = entry
	}
	if selected == nil || selected.VerifiedSince <= 0 || selected.VerifiedSince > self.firstDay(now).UnixMilli() {
		return nil
	}
	var raw, want string
	for _, record := range selected.Records {
		if record == nil {
			return nil
		}
		if record.Owner != "_dmarc."+domain+"." {
			continue
		}
		if raw != "" || record.Type != "TXT" || record.Have == "" || record.State != "ok" && record.State != "note" ||
			record.Reason != "" && record.Reason != "monitor_policy" {
			return nil
		}
		raw, want = record.Have, record.Want
	}
	// The service normalizes whitespace and the casing of policy tags.
	// Compare their meanings but edit only the owner's original text.
	parse := func(raw string) (map[string]string, []string, int) {
		if raw == "" || len(raw) > self.RecordBytes || strings.IndexFunc(raw, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			return nil, nil, 0
		}
		tags := map[string]string{}
		items := strings.Split(raw, ";")
		var pIndex int
		for index, item := range items {
			if index == len(items)-1 && strings.TrimSpace(item) == "" {
				continue
			}
			name, value, found := strings.Cut(item, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			value = strings.TrimSpace(value)
			if !found || name == "" || value == "" || tags[name] != "" || index == 0 && (name != "v" || value != "DMARC1") {
				return nil, nil, 0
			}
			for i, c := range name {
				if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '_') {
					return nil, nil, 0
				}
			}
			if name == "p" {
				pIndex = index
			}
			if name == "p" || name == "sp" || name == "np" {
				value = strings.ToLower(value)
			}
			tags[name] = value
		}
		return tags, items, pIndex
	}
	tags, items, pIndex := parse(raw)
	expected, _, _ := parse(want)
	if tags == nil || !maps.Equal(tags, expected) {
		return nil
	}
	if !strings.EqualFold(tags["adkim"], "s") {
		return nil
	}
	aspf := strings.ToLower(tags["aspf"])
	switch aspf {
	case "":
		aspf = "r"
	case "s", "r":
	default:
		return nil
	}
	if fraction := tags["pct"]; fraction != "" && fraction != "100" {
		return nil
	}
	current := strings.ToLower(tags["p"])
	next := ""
	switch current {
	case "none":
		next = "quarantine"
	case "quarantine":
		next = "reject"
	default:
		return nil
	}
	for _, name := range []string{"sp", "np"} {
		if level := tags[name]; level != "" && !slices.Contains([]string{"none", "quarantine", "reject"}, strings.ToLower(level)) {
			return nil
		}
	}
	// Locate the value after the equals sign. Keep all spacing, case and
	// extension tags outside that span exactly as the owner published them.
	item := items[pIndex]
	start := strings.IndexByte(item, '=') + 1
	start += len(item[start:]) - len(strings.TrimLeft(item[start:], " "))
	items[pIndex] = item[:start] + next + item[start+len(current):]
	changed := strings.Join(items, ";")
	if len(changed) > self.RecordBytes {
		return nil
	}
	return &GuidedMailPolicy{Domain: domain, Current: current, Next: next, Record: changed, policy: sha256.Sum256([]byte(raw)), verifiedSince: selected.VerifiedSince, aspf: aspf}
}

// Check the key audience independently of the mail records permission.
// A stale, tagged, read-only, remote or Community binding has no offer.
func (self *MailClient) guidedAuthority(binding *MailBinding, state *AclState, repoId Id) func() bool {
	allowed := self.mailRecordAuthority(binding)
	return func() bool {
		if !allowed() || binding.Engine.State() != state || binding.Network == nil || binding.Network().NetworkId != self.networkId {
			return false
		}
		storage := self.storageState()
		if storage == nil || storage.Mode != string(StorageModeHosted) || storage.GraceKind != "" || storage.HolderId != nil || binding.Grace != nil && binding.Grace().ReadOnly() {
			return false
		}
		current, ok := state.NetworkMailKeyRepo()
		return ok && current == repoId && slices.Contains(state.RepoReaders(repoId, self.clock.Now()), self.sidecarId)
	}
}

// Each call consumes any open review first. Recompute the evidence on
// approval, pinning both the local enrollment and the public policy.
// Return no private report details, even to the caller that approved it.
func (self *MailClient) GuidedMailPolicy(ctx context.Context, request *GuidedMailPolicyRequest) (*GuidedMailPolicy, error) {
	self.stateLock.Lock()
	prior := self.guidedReview
	self.guidedReview = nil
	self.guidedSequence++
	sequence := self.guidedSequence
	self.stateLock.Unlock()

	if request == nil || !ToolIdNames(request.Network, self.networkId) || self.networkId == (Id{}) ||
		!isNetworkLabelRoot(request.Domain) || strings.HasSuffix(request.Domain, ".") || strings.ToLower(request.Domain) != request.Domain {
		return nil, ErrMailRecordsApproval
	}
	domain, token := request.Domain, request.Review
	unavailable := func() (*GuidedMailPolicy, error) {
		if token != "" {
			return nil, ErrMailRecordsApproval
		}
		return &GuidedMailPolicy{}, nil
	}
	settings := self.settings.Guided
	binding, _, state, err := self.state()
	if err != nil || binding.Gkm == nil || settings == nil || settings.ReviewLifetime <= 0 {
		return unavailable()
	}
	api, ok := binding.Api.(mailGuidedApi)
	if !ok {
		return unavailable()
	}
	repoId, found := state.NetworkMailKeyRepo()
	if !found {
		return unavailable()
	}
	now := self.clock.Now()
	coverage := settings.CoverageSince
	if coverage.IsZero() || coverage.After(settings.firstDay(now)) {
		return unavailable()
	}
	authority := self.guidedAuthority(binding, state, repoId)
	allowed := func() bool {
		return self.settings.Guided == settings && settings.CoverageSince.Equal(coverage) && authority()
	}
	if !allowed() || token != "" && (prior == nil || prior.binding != binding || prior.state != state || prior.domain != domain || prior.token != token || !prior.allowed() || now.Before(prior.began) || !now.Before(prior.expires)) {
		return unavailable()
	}
	read := func() *GuidedMailPolicy {
		if ctx.Err() != nil || !allowed() {
			return nil
		}
		status, err := api.MailStatus(ctx)
		if err != nil || status == nil || !status.Enabled || !status.MaySendFromCustomDomains ||
			!slices.Contains(status.VerifiedDomains, domain) || !allowed() {
			return nil
		}
		records, err := api.GetMailRecords(ctx, false)
		if err != nil || !allowed() {
			return nil
		}
		return settings.proposal(records, domain, self.clock.Now())
	}
	offer := read()
	if offer == nil {
		return unavailable()
	}
	key, err := binding.Gkm.CurrentRepoKey(ctx, repoId)
	if err != nil || key == nil || key.RepoId() != repoId || key.Generation() == 0 || !allowed() {
		return unavailable()
	}
	evidence, ok := self.guidedEvidence(ctx, api, binding.Gkm, key, offer, now, allowed)
	if !ok {
		return unavailable()
	}
	current := read()
	if current == nil || *current != *offer {
		return unavailable()
	}
	latest, err := binding.Gkm.CurrentRepoKey(ctx, repoId)
	if err != nil || latest == nil || latest.RepoId() != repoId || latest.Generation() != key.Generation() ||
		!slices.Equal(latest.Commitment(), key.Commitment()) || !allowed() || token != "" && !prior.allowed() || ctx.Err() != nil {
		return unavailable()
	}
	finished := self.clock.Now()
	if finished.Before(now) || !finished.Before(now.Add(settings.ReviewLifetime)) || now.UTC().YearDay() != finished.UTC().YearDay() {
		return unavailable()
	}

	var challenge [sha256.Size]byte
	if token == "" {
		rand.Read(challenge[:])
	}
	offer.policy = [32]byte{}
	offer.verifiedSince = 0
	offer.aspf = ""
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	standing := binding.Engine.installed.Load()
	if self.closed || self.guidedSequence != sequence || self.binding != binding || standing == nil || standing.state != state || !settings.CoverageSince.Equal(coverage) {
		return unavailable()
	}
	if token != "" {
		if prior.evidence != evidence || !finished.Before(prior.expires) {
			return unavailable()
		}
		return offer, nil
	}
	offer.Review = hex.EncodeToString(challenge[:])
	offer.Record = ""
	self.guidedReview = &mailGuidedReview{binding: binding, state: state, domain: domain, token: offer.Review, evidence: evidence, allowed: allowed, began: finished, expires: finished.Add(settings.ReviewLifetime)}
	return offer, nil
}
