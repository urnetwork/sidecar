// The daemon's methods for a remote-mode app's spam reports (DESIGN.md §15.9's Mail tool 3, §21.8; QD-1768, QD-1819;
// MAIL-6, DEC-4; D-CORE-13): what sdk's Inbox().ReportSpam and its settings calls call on ur daemon, beside
// daemon_mail_unsubscribe.go.
//
//	mail.report_spam          a person's report of one message, by its id as mail.list names it
//	                          (MailClient.ReportSpam): what became of it at URnetwork's spam controls and at the sender's
//	                          provider, with the approval a person decides while the provider's waits, or the notice the
//	                          person must read before anything is sent
//	mail.report_settings      the person's two switches, whether they read the notice, and its text
//	                          (MailClient.SpamReportPreference)
//	mail.report_settings.set  a person's change to them (MailClient.SetSpamReportPreference)
//
// Each is a Confirm method for a known caller outside the hosted networks' Harness runs, as mail.flags is: a report
// names the person's address to someone else, so no MCP session, hook or ur command reaches one, and ur native-host
// relays none. Params are read strictly. A reply carries states, switches, an approval id and the notice, never an
// address, a domain or a header, and no refusal names one (I-13).

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The methods.
const (
	urMethodMailReportSpam        = "mail.report_spam"
	urMethodMailReportSettings    = "mail.report_settings"
	urMethodMailReportSettingsSet = "mail.report_settings.set"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailSpamReportMethods)
}

// The daemon's MailClient as the methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailSpamReportClient interface {
	ReportSpam(ctx context.Context, ref sidecar.MailMessageRef, args *sidecar.MailSpamReportArgs) (*sidecar.MailSpamReportResult, error)
	SpamReportPreference(ctx context.Context) (*sidecar.MailSpamReportPreference, error)
	SetSpamReportPreference(ctx context.Context, update *sidecar.MailSpamReportPreferenceUpdate) error
}

var _ urMailSpamReportClient = (*sidecar.MailClient)(nil)

// Refuses a report when the caller cannot be identified as a person outside the hosted Harness runs.
var errUrMailSpamReportPersonOnly = errors.New("reporting spam requires a confirmed caller outside a harness")

// mail.report_spam's params: the network, the message's id as mail.list names it, and whether the person has read the
// notice in the app.
type urMailReportSpamParams struct {
	Network    string `json:"network,omitempty"`
	Id         string `json:"id"`
	NoticeSeen bool   `json:"notice_seen,omitempty"`
}

// mail.report_settings.set's params: the network and the change.
type urMailReportSettingsParams struct {
	Network string `json:"network,omitempty"`
	sidecar.MailSpamReportPreferenceUpdate
}

// The methods over target, when its networks run mail: the caller is checked as mail.flags' is, against every hosted
// network's runs (urMailFlagsTarget), before the network's mail is opened.
func urMailSpamReportMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	personTarget, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	// the network's mail, for a person's confirmed call alone
	client := func(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailSpamReportClient, error) {
		inbox, err := personTarget.mailFlagsClient(ctx, network, urCallPid(call))
		if err != nil {
			if errors.Is(err, errUrMailFlagsPersonOnly) {
				return nil, errUrMailSpamReportPersonOnly
			}
			return nil, err
		}
		reports, ok := inbox.(urMailSpamReportClient)
		if !ok {
			return nil, errors.New("this daemon's mail has no spam reports")
		}
		return reports, nil
	}
	person := func(call *sidecar.DaemonCall) error {
		if !call.Confirmed || urCallPid(call) <= 0 {
			return errUrMailSpamReportPersonOnly
		}
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailReportSpam,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if err := person(call); err != nil {
					return nil, err
				}
				params := &urMailReportSpamParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				reports, err := client(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return reports.ReportSpam(ctx, ref, &sidecar.MailSpamReportArgs{Confirmed: true, NoticeSeen: params.NoticeSeen})
			},
		},
		{
			Name:    urMethodMailReportSettings,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if err := person(call); err != nil {
					return nil, err
				}
				params := &urMailNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				reports, err := client(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return reports.SpamReportPreference(ctx)
			},
		},
		{
			Name:    urMethodMailReportSettingsSet,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if err := person(call); err != nil {
					return nil, err
				}
				params := &urMailReportSettingsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				reports, err := client(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				if err := reports.SetSpamReportPreference(ctx, &params.MailSpamReportPreferenceUpdate); err != nil {
					return nil, err
				}
				return &urMailDoneReply{}, nil
			},
		},
	}
}
