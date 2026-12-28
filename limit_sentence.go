// The sentence a person reads when a limit refuses them (§20.7's Sentences; PAY-6, TIER-22). Every door answers the
// same QuotaRefusal: a key, the limit, what is used and when or how it lifts. This is the one place that says it in the
// words of an error, at DNS, evs and the config log alike. A sentence names the limit and its number and nothing of the
// network, a name or a path, so it may be shown and logged. What the apps, ur and the MCP tools show a person in its
// place, with what helps, is QuotaRefusalTextOf's (owner decision 1496).

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// What one limit counts, in words.
type limitWords struct {
	// One and several of what the limit counts: "send", "sends". For bytes, what follows the size: " of mail".
	one  string
	many string
	// What a plan that includes none of it lacks, where many does not say it: "mail".
	none string
	// The limit is a byte count, or a yes or no: a feature a plan has or not, named by many.
	bytes   bool
	feature bool
	// The window the count starts over in: " a day". Empty for a standing count.
	window string
	// Who met it, "Your network" when empty.
	subject string
	// Equal on every plan and never sold (D-QUOTA-7), so no sentence blames the plan or offers a higher one.
	everyPlan bool
	// The whole sentence, for a refusal that is no count.
	whole string
}

// By limit_key: §20.4's tier and abuse keys that refuse a person or their devices, then the keys of refusals that are
// no row of that table. server/model's TestLimitSentencesNameEveryKey holds the two tables together.
var limitKeyWords = map[string]*limitWords{
	"storage": {whole: "Your network can't add to its storage on URnetwork's servers."},
	"compute_balance": {
		whole: "Your network's compute balance can't cover more storage on URnetwork's servers.",
	},
	"data":                      {whole: "Your network has used all of its data."},
	"sidecar_clients":           {one: "device connected at once", many: "devices connected at once"},
	"top_level_client_limit":    {one: "device", many: "devices"},
	"dns_entries":               {one: "DNS record", many: "DNS records"},
	"tls_endpoints":             {one: "published address", many: "published addresses"},
	"config_admissions":         {one: "admitted device or agent", many: "admitted devices and agents"},
	"config_statements_per_min": {one: "network change", many: "network changes", window: " a minute"},
	"config_statements_burst":   {one: "network change at once", many: "network changes at once"},
	"config_statements_per_day": {one: "network change", many: "network changes", window: " a day"},
	"config_bases_per_min":      {one: "settings snapshot", many: "settings snapshots", window: " a minute"},
	"config_bases_per_day":      {one: "settings snapshot", many: "settings snapshots", window: " a day"},
	"evs_drops_per_day":         {one: "history removal", many: "history removals", window: " a day"},
	"acl_rules":                 {one: "access rule", many: "access rules"},
	"acl_groups":                {feature: true, many: "groups in access rules"},
	"acl_requests":              {feature: true, many: "access requests"},
	"acl_approvers_two":         {feature: true, many: "approval by two people"},
	"acl_network_shares":        {feature: true, many: "sharing with another network"},
	"smtp_connections_per_day":  {one: "send", many: "sends", window: " a day"},
	"smtp_bytes_per_day":        {bytes: true, many: " of mail", none: "sending mail", window: " a day"},
	"smtp_recipients_per_message": {
		one: "recipient a message", many: "recipients a message",
	},
	"smtp_recipients_per_day":     {one: "recipient", many: "recipients", window: " a day"},
	"smtp_message_bytes":          {bytes: true, many: " a message", none: "sending mail"},
	"smtp_burst":                  {one: "send at a time", many: "sends at a time"},
	"smtp_concurrent_connections": {one: "send at once", many: "sends at once"},
	"mail_inbound_message_bytes":  {bytes: true, many: " a received message", none: "receiving mail"},
	"mail_burners_active":         {one: "active address", many: "active addresses"},
	"mail_burner_creates_per_day": {one: "new address", many: "new addresses", window: " a day"},
	"tls_endpoint_concurrent":     {one: "visitor connection at once", many: "visitor connections at once"},
	"tls_endpoint_new_per_s":      {one: "new visitor connection", many: "new visitor connections", window: " a second"},
	"tls_endpoint_mbit_per_s":     {one: "megabit", many: "megabits", window: " a second"},

	"mail_group_members":             {one: "group member", many: "group members", everyPlan: true},
	"mail_inbound_recipients":        {one: "recipient a received message", many: "recipients a received message", everyPlan: true},
	"mail_inbound_repos_per_message": {one: "mailbox a received message", many: "mailboxes a received message", everyPlan: true},
	"probation_dns_entries": {
		one: "DNS record while it is new", many: "DNS records while it is new", everyPlan: true,
	},
	"evs_closure_bytes_per_day":      {bytes: true, many: " of rewriting for erasure", none: "rewriting for erasure", window: " a day", subject: "This device", everyPlan: true},
	"evs_closure_uploads_per_s":      {one: "erasure upload", many: "erasure uploads", window: " a second", everyPlan: true},
	"evs_closure_uploads_per_min":    {one: "erasure upload", many: "erasure uploads", window: " a minute", subject: "This device", everyPlan: true},
	"evs_drop_upload_bytes_per_day":  {bytes: true, many: " of uploads that remove history", none: "uploads that remove history", window: " a day", everyPlan: true},
	"evs_erasure_pushes_per_min":     {one: "erasure", many: "erasures", window: " a minute", everyPlan: true},
	"evs_drop_previews_per_day":      {one: "removal preview", many: "removal previews", window: " a day", subject: "This repo", everyPlan: true},
	"evs_subscribers_per_repo":       {one: "connected device", many: "connected devices", subject: "This repo", everyPlan: true},
	"evs_repos_per_client":           {one: "followed repo", many: "followed repos", subject: "This device", everyPlan: true},
	"evs_read_receipts_per_repo_day": {one: "read receipt", many: "read receipts", window: " a day", subject: "This repo", everyPlan: true},
	"evs_read_receipt_bytes":         {bytes: true, many: " a read receipt", none: "read receipts", subject: "This device", everyPlan: true},
	"dns_changes_per_hour":           {one: "DNS change", many: "DNS changes", window: " an hour", everyPlan: true},
	"dns_challenges_per_name_hour":   {one: "certificate check a name", many: "certificate checks a name", window: " an hour", everyPlan: true},
	"dns_dkim_selectors":             {one: "mail signing key", many: "mail signing keys", everyPlan: true},
	"directory_requests_pending":     {one: "waiting access request", many: "waiting access requests", subject: "This device", everyPlan: true},
	"directory_requests_per_day":     {one: "access request", many: "access requests", window: " a day", subject: "This device", everyPlan: true},
	"directory_requests_per_run":     {one: "access request a run", many: "access requests a run", subject: "This device", everyPlan: true},
	"directory_target_pending":       {one: "waiting request for one device", many: "waiting requests for one device", everyPlan: true},
	"directory_card_bytes":           {bytes: true, many: " a directory card", none: "directory cards", subject: "This device", everyPlan: true},

	// a Team route on another plan, and a join or a member's role past the paid seats (§20.9)
	"team":                 {whole: "This needs the Team plan."},
	QuotaLimitKeyTeamSeats: {one: "paid seat", many: "paid seats", subject: "Your team"},
	// a local store's holder, whatever the plan (§11.13.1)
	QuotaLimitKeyStoreCap:  {whole: "The device that keeps your network's storage has reached the cap set on it."},
	QuotaLimitKeyStoreDisk: {whole: "The device that keeps your network's storage is out of free space."},
	// §21.6 and owner decision 96
	"screen_review": {whole: "A person at URnetwork reviews this name before it can be used."},
	"verification":  {whole: "Verify your account first."},
}

// Whether limitKey is one of the limits this build has words for. A caller that must not pass on the server's text, an
// SDK call that sent a credential, shows a key only when this holds.
func LimitKeyKnown(limitKey string) bool {
	_, ok := limitKeyWords[limitKey]
	return ok
}

// The sentence of a refusal, "" for none: which limit, its number, and how it lifts, a higher plan or time. A key this
// build does not know still says that a limit was met, by its key.
func LimitSentence(refusal *QuotaRefusal) string {
	if refusal == nil || refusal.LimitKey == "" {
		return ""
	}
	words, ok := limitKeyWords[refusal.LimitKey]
	if !ok {
		words = &limitWords{whole: "Your network has reached a limit."}
		if isSidecarApiCode(refusal.LimitKey) {
			words.whole = fmt.Sprintf("Your network has reached a limit (%s).", refusal.LimitKey)
		}
	}
	sentences := []string{words.sentence(refusal)}
	if 0 < refusal.RetryAfterMs {
		sentences = append(sentences, fmt.Sprintf("Try again in %s.", limitWaitWords(time.Duration(refusal.RetryAfterMs)*time.Millisecond)))
	}
	switch {
	case !refusal.Upgrade:
	case refusal.LimitKey == QuotaLimitKeyTeamSeats:
		sentences = append(sentences, "An Owner or a Billing admin can add a seat at ur.io.")
	case refusal.LimitKey == "compute_balance":
		sentences = append(sentences, "Adding credit lifts this.")
	case words.whole == "" && !words.everyPlan:
		sentences = append(sentences, "A higher plan lifts this.")
	}
	return strings.Join(sentences, " ")
}

// The refusal as the person reads it: whose limit it is, and what the plan includes.
func (self *limitWords) sentence(refusal *QuotaRefusal) string {
	if self.whole != "" {
		return self.whole
	}
	subject := self.subject
	if subject == "" {
		subject = "Your network"
	}
	if self.feature || refusal.Limit <= 0 {
		included := self.many
		if self.none != "" {
			included = self.none
		}
		if self.everyPlan || refusal.LimitKey == QuotaLimitKeyTeamSeats {
			return fmt.Sprintf("%s can't have more %s now.", subject, included)
		}
		return fmt.Sprintf("%s's plan doesn't include %s.", subject, included)
	}
	amount := ""
	switch {
	case self.bytes:
		amount = ByteCountWords(refusal.Limit, false) + self.many
	case refusal.Limit == 1:
		amount = "1 " + self.one
	default:
		amount = limitCountWords(refusal.Limit) + " " + self.many
	}
	switch {
	case refusal.LimitKey == QuotaLimitKeyTeamSeats:
		return fmt.Sprintf("%s is using all of its %s.", subject, amount)
	case self.everyPlan:
		return fmt.Sprintf("%s has reached the limit of %s%s.", subject, amount, self.window)
	default:
		return fmt.Sprintf("%s has reached its plan's limit of %s%s.", subject, amount, self.window)
	}
}

// 20,000 for 20000.
func limitCountWords(count int64) string {
	digits := strconv.FormatInt(max(count, 0), 10)
	words := strings.Builder{}
	for i, digit := range digits {
		if 0 < i && (len(digits)-i)%3 == 0 {
			words.WriteByte(',')
		}
		words.WriteRune(digit)
	}
	return words.String()
}

// A wait in the largest whole unit of seconds, minutes and hours, rounded up, so a person who waits it out never comes
// back early. One that rounds up to a whole minute or hour is said as that: 59 minutes and 1 second is 1 hour.
func limitWaitWords(wait time.Duration) string {
	in := func(unit time.Duration, one string, many string) string {
		count := int64((wait + unit - 1) / unit)
		if count <= 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", count, many)
	}
	switch {
	case wait <= time.Minute-time.Second:
		return in(time.Second, "second", "seconds")
	case wait <= time.Hour-time.Minute:
		return in(time.Minute, "minute", "minutes")
	default:
		return in(time.Hour, "hour", "hours")
	}
}

// A byte count in the smallest of bytes, KB (whole) and MB or GB (to a tenth) that holds it under 1,000, rounded up
// or down at that precision. Rounding up past 999 of a unit reads in the next.
func ByteCountWords(byteCount int64, roundUp bool) string {
	byteCount = max(byteCount, 0)
	type byteUnit struct {
		name string
		// the bytes in one of the unit, and in one step of the precision shown
		unitByteCount int64
		stepByteCount int64
	}
	units := []byteUnit{
		{name: "bytes", unitByteCount: 1, stepByteCount: 1},
		{name: "KB", unitByteCount: 1000, stepByteCount: 1000},
		{name: "MB", unitByteCount: 1000 * 1000, stepByteCount: 100 * 1000},
		{name: "GB", unitByteCount: 1000 * 1000 * 1000, stepByteCount: 100 * 1000 * 1000},
	}
	for i, unit := range units {
		steps := byteCount / unit.stepByteCount
		if roundUp && byteCount%unit.stepByteCount != 0 {
			steps += 1
		}
		stepsPerUnit := unit.unitByteCount / unit.stepByteCount
		if i < len(units)-1 && 1000*stepsPerUnit <= steps {
			continue
		}
		switch {
		case unit.unitByteCount == 1 && steps == 1:
			return "1 byte"
		case stepsPerUnit == 1:
			return fmt.Sprintf("%d %s", steps, unit.name)
		default:
			return fmt.Sprintf("%d.%d %s", steps/stepsPerUnit, steps%stepsPerUnit, unit.name)
		}
	}
	return ""
}
