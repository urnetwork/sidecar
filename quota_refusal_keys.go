// The keys a refusal of a limit can carry (QuotaRefusal.LimitKey; §20.4, §20.7), each with what helps a person: the
// one list the apps' and ur's texts are held to, so that no refusal reaches a screen without a sentence. A new limit
// adds its key here, and a server test holds that every key it refuses with is in it.
//
// No connect type is named, and every leg has it: the page Worker shows refusals too.

package sidecar

// What a refusal of a limit asks of the person.
type QuotaRefusalHelp string

const (
	// Something of the same kind has to go first: a device disconnected, a session's own identity removed, a DNS entry
	// deleted. Where Upgrade is set, a bigger plan helps too.
	QuotaRefusalHelpFree QuotaRefusalHelp = "free"
	// The count starts again by itself, after RetryAfterMs. Where Upgrade is set, a bigger plan has more.
	QuotaRefusalHelpWait QuotaRefusalHelp = "wait"
	// The plan doesn't have it: only another plan does.
	QuotaRefusalHelpPlan QuotaRefusalHelp = "plan"
	// Money: the credit doesn't cover it.
	QuotaRefusalHelpPay QuotaRefusalHelp = "pay"
	// The one asked for is too large for the plan or for anybody: a smaller one passes.
	QuotaRefusalHelpSmaller QuotaRefusalHelp = "smaller"
	// The person proves their address first.
	QuotaRefusalHelpVerify QuotaRefusalHelp = "verify"
	// Somebody at URnetwork looks at it first; CaseId names the case.
	QuotaRefusalHelpReview QuotaRefusalHelp = "review"
	// The holder's own disk or its own setting, never a plan.
	QuotaRefusalHelpDevice QuotaRefusalHelp = "device"
)

// How many devices of a network may be connected at once: each plan's concurrent_clients, the one limit on
// connections (owner decision 1515). A device counts once, with everything that runs on it.
const QuotaLimitKeyConcurrentClients = "concurrent_clients"

// The most top-level clients a network may have made, connected or not: a guard against abuse, equal on every plan.
const QuotaLimitKeyTopLevelClients = "top_level_client_limit"

// One key of the list.
type QuotaRefusalKey struct {
	Key string
	// What helps, unless UntilMs is set.
	Help QuotaRefusalHelp
	// Whether a network in its first seven days has a lower limit of this key, whose refusal has UntilMs, their end:
	// waiting until then helps, and no plan does.
	FirstDays bool
}

// Every key a refusal can carry, in the order a person meets them.
var QuotaRefusalKeys = []QuotaRefusalKey{
	{Key: QuotaLimitKeyConcurrentClients, Help: QuotaRefusalHelpFree},
	{Key: QuotaLimitKeyTopLevelClients, Help: QuotaRefusalHelpFree},
	{Key: "config_admissions", Help: QuotaRefusalHelpFree},
	{Key: "storage", Help: QuotaRefusalHelpFree},
	{Key: "compute_balance", Help: QuotaRefusalHelpPay},
	{Key: "data", Help: QuotaRefusalHelpPay},
	{Key: "team", Help: QuotaRefusalHelpPlan},
	{Key: AclTlsEndpointsLimitKey, Help: QuotaRefusalHelpFree, FirstDays: true},
	{Key: "dns_entries", Help: QuotaRefusalHelpFree},
	{Key: "probation_dns_entries", Help: QuotaRefusalHelpFree, FirstDays: true},
	{Key: "dns_changes_per_hour", Help: QuotaRefusalHelpWait},
	{Key: "dns_dkim_selectors", Help: QuotaRefusalHelpFree},
	{Key: "verification", Help: QuotaRefusalHelpVerify},
	{Key: "screen_review", Help: QuotaRefusalHelpReview},
	{Key: "acl_network_shares", Help: QuotaRefusalHelpPlan},
	{Key: "acl_rules", Help: QuotaRefusalHelpFree},
	{Key: "acl_groups", Help: QuotaRefusalHelpPlan},
	{Key: "acl_approvers_two", Help: QuotaRefusalHelpPlan},
	{Key: "config_statements_per_min", Help: QuotaRefusalHelpWait},
	{Key: "config_statements_per_day", Help: QuotaRefusalHelpWait},
	{Key: "config_bases_per_min", Help: QuotaRefusalHelpWait},
	{Key: "config_bases_per_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_drops_per_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_drop_previews_per_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_drop_upload_bytes_per_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_read_receipts_per_repo_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_read_receipt_bytes", Help: QuotaRefusalHelpSmaller},
	{Key: "evs_closure_uploads_per_min", Help: QuotaRefusalHelpWait},
	{Key: "evs_closure_uploads_per_s", Help: QuotaRefusalHelpWait},
	{Key: "evs_closure_bytes_per_day", Help: QuotaRefusalHelpWait},
	{Key: "evs_repos_per_client", Help: QuotaRefusalHelpFree},
	{Key: "evs_subscribers_per_repo", Help: QuotaRefusalHelpFree},
	{Key: "smtp_connections_per_day", Help: QuotaRefusalHelpWait},
	{Key: "smtp_bytes_per_day", Help: QuotaRefusalHelpWait},
	{Key: "smtp_recipients_per_day", Help: QuotaRefusalHelpWait},
	{Key: "smtp_recipients_per_message", Help: QuotaRefusalHelpSmaller},
	{Key: "smtp_message_bytes", Help: QuotaRefusalHelpSmaller},
	{Key: "smtp_burst", Help: QuotaRefusalHelpWait},
	{Key: "smtp_concurrent_connections", Help: QuotaRefusalHelpWait},
	{Key: "mail_burners_active", Help: QuotaRefusalHelpFree},
	{Key: "mail_burner_creates_per_day", Help: QuotaRefusalHelpWait},
	{Key: "directory_requests_pending", Help: QuotaRefusalHelpFree},
	{Key: "directory_requests_per_day", Help: QuotaRefusalHelpWait},
	{Key: QuotaLimitKeyStoreCap, Help: QuotaRefusalHelpDevice},
	{Key: QuotaLimitKeyStoreDisk, Help: QuotaRefusalHelpDevice},
}

// The list's row of key, or false for a key this build does not know.
func QuotaRefusalKeyOf(key string) (QuotaRefusalKey, bool) {
	for _, refusalKey := range QuotaRefusalKeys {
		if refusalKey.Key == key {
			return refusalKey, true
		}
	}
	return QuotaRefusalKey{}, false
}

// Whether the network has room for more devices beside those connected, by limits: nil for room, else the refusal,
// which is what a program shows before it starts something that would be a device of its own, such as a computer in the
// cloud. An answer that does not say what is connected refuses nothing here: the server decides at the connection.
func QuotaDeviceRoom(limits *QuotaLimits, more int64) *QuotaRefusal {
	if limits == nil || limits.DevicesConnected == nil {
		return nil
	}
	limit, ok := limits.Limits[QuotaLimitKeyConcurrentClients]
	if !ok || limit < 0 || *limits.DevicesConnected+more <= limit {
		return nil
	}
	return &QuotaRefusal{LimitKey: QuotaLimitKeyConcurrentClients, Limit: limit, Used: *limits.DevicesConnected, Upgrade: limits.Tier == "free"}
}
