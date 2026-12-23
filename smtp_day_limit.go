//go:build !ios_extension

// The daily limit that holds a message back (§14.7, §14.14, §20.4; TIER-22). The edge answers a preamble past a limit
// QUOTA and when to try again, and names no limit. The sender reads which one from GET /smtp/status, its network's own
// limits and the day's counts, as it reads the send's result. It is read each time and kept nowhere: by the time the
// queue tries again the day's counts have started over.

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// §20.4's daily mail limits, by the keys GET /smtp/status names them with: identifiers, not settings.
const (
	// One a message to one recipient domain.
	SmtpDayLimitConnections = "smtp_connections_per_day"
	SmtpDayLimitRecipients  = "smtp_recipients_per_day"
	SmtpDayLimitBytes       = "smtp_bytes_per_day"
)

// One daily limit of the network's plan.
type SmtpDayLimit struct {
	// SmtpDayLimitConnections, SmtpDayLimitRecipients or SmtpDayLimitBytes.
	Key string `json:"key"`
	// What the plan allows in a UTC day.
	Count int64 `json:"count"`
}

// The part of GET /smtp/status a sender reads.
type SmtpNetworkStatus struct {
	// Whether the network is held to its limits (§20.7).
	Enforced bool
	// §20.4's smtp_* limits by key: -1 none, 0 not included.
	Limits map[string]int64
	// Today's counts by the limit each is held to; nil where the edges' counters did not answer.
	TodayCounts map[string]int64
}

// The daily limit the network has used up, nil for none. The edge holds a message to them in this order.
func (self *SmtpNetworkStatus) SpentDayLimit() *SmtpDayLimit {
	if !self.Enforced || self.TodayCounts == nil {
		return nil
	}
	for _, key := range []string{SmtpDayLimitConnections, SmtpDayLimitRecipients, SmtpDayLimitBytes} {
		if limit := self.Limits[key]; 0 < limit && limit <= self.TodayCounts[key] {
			return &SmtpDayLimit{Key: key, Count: limit}
		}
	}
	return nil
}

// GET /smtp/status: the bearer's network's mail limits and today's counts (§14.14). An answer without its limits is
// not the route's.
func (self *SidecarApi) SmtpStatus(ctx context.Context) (*SmtpNetworkStatus, error) {
	route := "GET /smtp/status"
	answer := struct {
		Enforced *bool            `json:"enforced"`
		Limits   map[string]int64 `json:"limits"`
		Today    *struct {
			ConnectionCount int64 `json:"connection_count"`
			RecipientCount  int64 `json:"recipient_count"`
			ByteCount       int64 `json:"byte_count"`
		} `json:"today"`
	}{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "smtp_status",
		method:    "GET",
		url:       self.settings.ApiUrl + "/smtp/status",
		bearer:    true,
	}, nil, &answer)
	if err != nil {
		return nil, err
	}
	if answer.Enforced == nil || answer.Limits == nil {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	status := &SmtpNetworkStatus{Enforced: *answer.Enforced, Limits: answer.Limits}
	if today := answer.Today; today != nil {
		status.TodayCounts = map[string]int64{
			SmtpDayLimitConnections: today.ConnectionCount, SmtpDayLimitRecipients: today.RecipientCount, SmtpDayLimitBytes: today.ByteCount,
		}
	}
	return status, nil
}

// What reads the network's mail limits, which *SidecarApi is. A host that binds an api without it names no limit.
type smtpStatusApi interface {
	SmtpStatus(ctx context.Context) (*SmtpNetworkStatus, error)
}

// Names the daily limit in force on each domain of results that waits and has reached no mail server, the limit read once
// for them all. One that cannot be read within LimitReadTimeout leaves the results as they were: when each is tried
// again still stands.
func (self *MailClient) nameDayLimit(ctx context.Context, results ...*SmtpSendResult) {
	now := self.clock.Now()
	waits := func(outcome *SmtpDomainOutcome) bool {
		return outcome != nil && outcome.Outcome == SmtpOutcomeDeferred && outcome.TlsLevel == SmtpTlsLevelUnreached &&
			outcome.ReplyCode == 0 && now.Before(outcome.UpdateTime.Add(outcome.RetryAfter))
	}
	if !slices.ContainsFunc(results, func(result *SmtpSendResult) bool {
		return result != nil && slices.ContainsFunc(result.Domains, waits)
	}) {
		return
	}
	binding, _, err := self.bound()
	if err != nil {
		return
	}
	api, ok := binding.Api.(smtpStatusApi)
	if !ok {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, self.sendSettings().LimitReadTimeout)
	defer cancel()
	status, err := api.SmtpStatus(readCtx)
	if err != nil {
		return
	}
	limit := status.SpentDayLimit()
	if limit == nil {
		return
	}
	for _, result := range results {
		if result == nil {
			continue
		}
		// the outcomes may be the send watch's own
		result.Domains = slices.Clone(result.Domains)
		for index, outcome := range result.Domains {
			if waits(outcome) {
				named := *outcome
				named.DayLimit = limit
				result.Domains[index] = &named
			}
		}
	}
}
