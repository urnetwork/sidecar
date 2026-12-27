// What a person reads at a limit (owner decision 1496, whose limits hold from the release's first day): which limit it
// is and how much of it is used, then what helps. The one mapping from a refusal's key to its words: the apps show the
// text ids in their language (localizations/keys, through the sdk), ur says the same sentences in English. A key with no
// row reads as one of the network's limits, never as its key.
//
// No connect type is named, and every leg has it: the page Worker shows refusals too.

package sidecar

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// One sentence: its id among the apps' texts, and its English. {used} and {limit} are the refusal's, and {time} or
// {date} is when it ends.
type QuotaSentence struct {
	Key     string
	English string
}

// The first sentence: the limit, and how much of it is used.
var (
	quotaFactDevices        = QuotaSentence{"limit_fact_devices", "Devices connected: {used} of {limit}."}
	quotaFactDevicesAdded   = QuotaSentence{"limit_fact_devices_added", "Devices added to your network: {used} of {limit}."}
	quotaFactAccess         = QuotaSentence{"limit_fact_access", "Entries in your network’s access list: {used} of {limit}."}
	quotaFactStorage        = QuotaSentence{"limit_fact_storage", "Storage used: {used} of {limit}."}
	quotaFactCredit         = QuotaSentence{"limit_fact_credit", "Your compute credit doesn’t cover this."}
	quotaFactData           = QuotaSentence{"limit_fact_data", "Your data is used up."}
	quotaFactPlan           = QuotaSentence{"limit_fact_plan", "Your plan doesn’t include this."}
	quotaFactAddresses      = QuotaSentence{"limit_fact_addresses", "Public addresses in use: {used} of {limit}."}
	quotaFactDns            = QuotaSentence{"limit_fact_dns", "DNS entries: {used} of {limit}."}
	quotaFactVerify         = QuotaSentence{"limit_fact_verify", "This needs a verified email address or phone number."}
	quotaFactReview         = QuotaSentence{"limit_fact_review", "Someone at URnetwork checks this name first."}
	quotaFactRules          = QuotaSentence{"limit_fact_rules", "Rules: {used} of {limit}."}
	quotaFactChanges        = QuotaSentence{"limit_fact_changes", "Changes so far: {used} of {limit}."}
	quotaFactUploads        = QuotaSentence{"limit_fact_uploads", "Uploads today: {used} of {limit}."}
	quotaFactMailDay        = QuotaSentence{"limit_fact_mail_day", "Emails sent today: {used} of {limit}."}
	quotaFactMailPeopleDay  = QuotaSentence{"limit_fact_mail_people_day", "People emailed today: {used} of {limit}."}
	quotaFactMailSizeDay    = QuotaSentence{"limit_fact_mail_size_day", "Mail sent today: {used} of {limit}."}
	quotaFactMailPeople     = QuotaSentence{"limit_fact_mail_people", "People in this email: {used}, at most {limit}."}
	quotaFactMailSize       = QuotaSentence{"limit_fact_mail_size", "Size of this email: {used}, at most {limit}."}
	quotaFactMailBurst      = QuotaSentence{"limit_fact_mail_burst", "Emails sent in a short time: {used} of {limit}."}
	quotaFactMailAddresses  = QuotaSentence{"limit_fact_mail_addresses", "Mail addresses: {used} of {limit}."}
	quotaFactMailAddressDay = QuotaSentence{"limit_fact_mail_addresses_day", "Mail addresses created today: {used} of {limit}."}
	quotaFactRequests       = QuotaSentence{"limit_fact_requests", "Access requests: {used} of {limit}."}
	quotaFactStoreCap       = QuotaSentence{"limit_fact_store_cap", "Space on the device that keeps your files: {used} of {limit}."}
	quotaFactStoreDisk      = QuotaSentence{"limit_fact_store_disk", "The device that keeps your files is almost full."}
	quotaFactMailOutside    = QuotaSentence{"limit_fact_mail_outside", "Your network can’t send mail to addresses outside URnetwork yet."}
	quotaFactOther          = QuotaSentence{"limit_fact_other", "Your network has reached one of its limits."}
	quotaHelpDisconnect     = QuotaSentence{"limit_help_disconnect", "Disconnect URnetwork on another device, then try again."}
	quotaHelpDisconnectPlan = QuotaSentence{"limit_help_disconnect_plan", "Disconnect URnetwork on another device, or change to a bigger plan."}
	quotaHelpRemove         = QuotaSentence{"limit_help_remove", "Remove one you don’t need, then try again."}
	quotaHelpRemovePlan     = QuotaSentence{"limit_help_remove_plan", "Remove one you don’t need, or change to a bigger plan."}
	quotaHelpStop           = QuotaSentence{"limit_help_stop", "Stop one, then try again."}
	quotaHelpStopPlan       = QuotaSentence{"limit_help_stop_plan", "Stop one, or change to a bigger plan."}
	quotaHelpSpace          = QuotaSentence{"limit_help_space", "Delete files or mail you don’t need, then try again."}
	quotaHelpSpacePlan      = QuotaSentence{"limit_help_space_plan", "Delete files or mail you don’t need, or change to a bigger plan."}
	quotaHelpWait           = QuotaSentence{"limit_help_wait", "You can go on from {time}."}
	quotaHelpWaitPlan       = QuotaSentence{"limit_help_wait_plan", "You can go on from {time}, or now with a bigger plan."}
	quotaHelpLater          = QuotaSentence{"limit_help_later", "Try again later."}
	quotaHelpSmaller        = QuotaSentence{"limit_help_smaller", "Make it smaller, or send it to fewer people."}
	quotaHelpSmallerPlan    = QuotaSentence{"limit_help_smaller_plan", "Make it smaller, send it to fewer people, or change to a bigger plan."}
	quotaHelpPlan           = QuotaSentence{"limit_help_plan", "A bigger plan includes it."}
	quotaHelpCredit         = QuotaSentence{"limit_help_credit", "Add credit, then try again."}
	quotaHelpVerify         = QuotaSentence{"limit_help_verify", "Verify one in your account, then try again."}
	quotaHelpReview         = QuotaSentence{"limit_help_review", "Try again once that’s done."}
	quotaHelpNew            = QuotaSentence{"limit_help_new", "Your network is new. To prevent abuse, this limit is lower until {date}. To add another before that, remove one."}
	quotaHelpNewMail        = QuotaSentence{"limit_help_new_mail", "To prevent abuse, a new network waits until {date}."}
)

// A row of the mapping: the sentences of one key.
type quotaTextRow struct {
	fact QuotaSentence
	help QuotaSentence
	// In place of help where the refusal says that a bigger plan lifts the limit, or, with credit, where more credit does.
	offer QuotaSentence
	// Whether limit and used count bytes.
	bytes bool
	// Whether offer is about credit, not a plan, and stands without the refusal's Upgrade.
	credit bool
}

var quotaTextRows = func() map[string]quotaTextRow {
	wait := func(fact QuotaSentence, bytes bool) quotaTextRow {
		return quotaTextRow{fact: fact, help: quotaHelpWait, offer: quotaHelpWaitPlan, bytes: bytes}
	}
	plan := quotaTextRow{fact: quotaFactPlan, offer: quotaHelpPlan}
	rows := map[string]quotaTextRow{
		QuotaLimitKeyConcurrentClients: {fact: quotaFactDevices, help: quotaHelpDisconnect, offer: quotaHelpDisconnectPlan},
		QuotaLimitKeyTopLevelClients:   {fact: quotaFactDevicesAdded, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"config_admissions":            {fact: quotaFactAccess, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"storage":                      {fact: quotaFactStorage, help: quotaHelpSpace, offer: quotaHelpSpacePlan, bytes: true},
		"compute_balance":              {fact: quotaFactCredit, offer: quotaHelpCredit, credit: true},
		"data":                         {fact: quotaFactData, offer: quotaHelpPlan},
		"team":                         plan,
		"acl_network_shares":           plan,
		"acl_groups":                   plan,
		"acl_approvers_two":            plan,
		AclTlsEndpointsLimitKey:        {fact: quotaFactAddresses, help: quotaHelpStop, offer: quotaHelpStopPlan},
		"dns_entries":                  {fact: quotaFactDns, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"probation_dns_entries":        {fact: quotaFactDns, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"verification":                 {fact: quotaFactVerify, help: quotaHelpVerify},
		"screen_review":                {fact: quotaFactReview, help: quotaHelpReview},
		"acl_rules":                    {fact: quotaFactRules, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"smtp_recipients_per_message":  {fact: quotaFactMailPeople, help: quotaHelpSmaller, offer: quotaHelpSmallerPlan},
		"smtp_message_bytes":           {fact: quotaFactMailSize, help: quotaHelpSmaller, offer: quotaHelpSmallerPlan, bytes: true},
		"mail_burners_active":          {fact: quotaFactMailAddresses, help: quotaHelpRemove, offer: quotaHelpRemovePlan},
		"directory_requests_pending":   {fact: quotaFactRequests, help: quotaHelpLater},
		"directory_requests_per_day":   wait(quotaFactRequests, false),
		QuotaLimitKeyStoreCap:          {fact: quotaFactStoreCap, help: quotaHelpSpace, bytes: true},
		QuotaLimitKeyStoreDisk:         {fact: quotaFactStoreDisk, help: quotaHelpSpace},
		// a hand's work reaches neither: what a program sends too much of, so the sentence says that there is a limit
		"dns_dkim_selectors":             {fact: quotaFactOther, help: quotaHelpLater},
		"evs_repos_per_client":           {fact: quotaFactOther, help: quotaHelpLater},
		"evs_subscribers_per_repo":       {fact: quotaFactOther, help: quotaHelpLater},
		"evs_read_receipt_bytes":         {fact: quotaFactOther, help: quotaHelpLater},
		"evs_read_receipts_per_repo_day": wait(quotaFactOther, false),
		"evs_drop_previews_per_day":      wait(quotaFactOther, false),
		"evs_closure_uploads_per_s":      wait(quotaFactOther, false),
		"evs_closure_uploads_per_min":    wait(quotaFactOther, false),
		"evs_closure_bytes_per_day":      wait(quotaFactUploads, true),
		"evs_drop_upload_bytes_per_day":  wait(quotaFactUploads, true),
		"evs_drops_per_day":              wait(quotaFactChanges, false),
		"dns_changes_per_hour":           wait(quotaFactChanges, false),
		"config_statements_per_min":      wait(quotaFactChanges, false),
		"config_statements_per_day":      wait(quotaFactChanges, false),
		"config_bases_per_min":           wait(quotaFactChanges, false),
		"config_bases_per_day":           wait(quotaFactChanges, false),
		"smtp_connections_per_day":       wait(quotaFactMailDay, false),
		"smtp_recipients_per_day":        wait(quotaFactMailPeopleDay, false),
		"smtp_bytes_per_day":             wait(quotaFactMailSizeDay, true),
		"smtp_burst":                     wait(quotaFactMailBurst, false),
		"smtp_concurrent_connections":    wait(quotaFactMailBurst, false),
		"mail_burner_creates_per_day":    wait(quotaFactMailAddressDay, false),
		QuotaTextMailOutside:             {fact: quotaFactMailOutside, help: quotaHelpLater},
	}
	return rows
}()

// No limit's key but a text's: internet mail that a new network can't send yet, whose refusal has UntilMs alone. No
// server sends it.
const QuotaTextMailOutside = "mail_outside"

// What a refusal says.
type QuotaRefusalText struct {
	Fact QuotaSentence
	// What helps wherever it is read; its Key is "" where only Offer does.
	Help QuotaSentence
	// In place of Help where the reader may be offered a bigger plan or more credit; its Key is "" for none. An app says
	// it only where it sells that itself.
	Offer QuotaSentence
	// Offer is about credit, not a plan.
	OfferIsCredit bool

	Used  int64
	Limit int64
	// Used and Limit count bytes.
	Bytes bool
	// When it ends by itself, in Unix milliseconds, 0 for never or not known; UntilIsDay where a day says it.
	UntilMs    int64
	UntilIsDay bool
}

// The words of refusal at now. A key this build does not know, and none, read as one of the network's limits.
func QuotaRefusalTextOf(refusal *QuotaRefusal, now time.Time) *QuotaRefusalText {
	if refusal == nil {
		refusal = &QuotaRefusal{}
	}
	row, ok := quotaTextRows[refusal.LimitKey]
	if !ok {
		row = quotaTextRow{fact: quotaFactOther, help: quotaHelpLater}
		if refusal.RetryAfterMs != 0 {
			row.help = quotaHelpWait
		}
	}
	text := &QuotaRefusalText{Fact: row.fact, Help: row.help, Used: max(0, refusal.Used), Limit: max(0, refusal.Limit), Bytes: row.bytes}
	if refusal.Upgrade || row.credit {
		text.Offer, text.OfferIsCredit = row.offer, row.credit
	}
	if now.UnixMilli() < refusal.UntilMs {
		// a new network's lower limit: no plan lifts it
		text.Help, text.Offer, text.OfferIsCredit = quotaHelpNew, QuotaSentence{}, false
		if refusal.LimitKey == QuotaTextMailOutside {
			text.Help = quotaHelpNewMail
		}
		text.UntilMs, text.UntilIsDay = refusal.UntilMs, true
		return text
	}
	if row.help == quotaHelpWait || text.Help == quotaHelpWait {
		if refusal.RetryAfterMs == 0 {
			text.Help, text.Offer = quotaHelpLater, QuotaSentence{}
		} else {
			text.UntilMs = now.Add(time.Duration(refusal.RetryAfterMs) * time.Millisecond).UnixMilli()
		}
	}
	return text
}

// The text in English, as ur says it: what helps includes the plan or the credit, since ur's reader may have either.
func (self *QuotaRefusalText) English(location *time.Location) string {
	number := func(count int64) string {
		if self.Bytes {
			return quotaByteWords(count)
		}
		return quotaCountWords(count)
	}
	until := time.UnixMilli(self.UntilMs).In(location)
	words := strings.NewReplacer(
		"{used}", number(self.Used), "{limit}", number(self.Limit),
		"{time}", until.Format("2 January 15:04"), "{date}", until.Format("2 January 2006"),
	)
	help := self.Help
	if self.Offer.Key != "" {
		help = self.Offer
	}
	return strings.TrimSpace(words.Replace(self.Fact.English + " " + help.English))
}

// The refusal in English for a person at a terminal.
func (self *SidecarApiError) quotaWords() string {
	return QuotaRefusalTextOf(self.QuotaRefusal, time.Now()).English(time.Local)
}

// 2,000 for 2000.
func quotaCountWords(count int64) string {
	digits := strconv.FormatInt(count, 10)
	for i := len(digits) - 3; 0 < i; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

// 10 GB for 10000000000, in the decimal units the price of storage and the apps' sizes have.
func quotaByteWords(count int64) string {
	for _, unit := range []struct {
		name string
		size int64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}} {
		if unit.size <= count {
			return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(count)/float64(unit.size)), ".0") + " " + unit.name
		}
	}
	return quotaCountWords(count) + " B"
}

// Every sentence of the mapping, once each: what the apps' texts are held to.
func QuotaSentences() []QuotaSentence {
	sentences := []QuotaSentence{quotaHelpWait, quotaHelpLater, quotaHelpNew, quotaHelpNewMail, quotaFactOther}
	for _, row := range quotaTextRows {
		sentences = append(sentences, row.fact, row.help, row.offer)
	}
	slices.SortFunc(sentences, func(a QuotaSentence, b QuotaSentence) int { return strings.Compare(a.Key, b.Key) })
	sentences = slices.Compact(sentences)
	return slices.DeleteFunc(sentences, func(sentence QuotaSentence) bool { return sentence.Key == "" })
}
