// One preview and one human approval for the proposed fixes. A substituted
// key has its own approval, on the device whose key the person sees.
package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodMailRecords    = "mail.records"
	urMethodMailRecordsFix = "mail.records.fix"
)

// Optional for older hosts. Never treat an absent method as a healthy check.
type urMailRecordsClient interface {
	MailRecords(context.Context, *sidecar.MailRecordsRequest) (*sidecar.MailRecords, error)
}

// Attach only to the daemon control interface.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailRecordsMethods)
}

// The confirmed method also checks the authenticated originating process
// against the running harnesses on every network the daemon hosts.
func urMailRecordsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	var methods []*sidecar.DaemonMethod
	for _, name := range []string{urMethodMailRecords, urMethodMailRecordsFix} {
		changes := name == urMethodMailRecordsFix
		methods = append(methods, &sidecar.DaemonMethod{
			Name: name, Confirm: changes,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				request := &sidecar.MailRecordsRequest{}
				if err := decodeUrParams(call, request); err != nil {
					return nil, err
				}
				if request.Action == "" {
					request.Action = "read"
				}
				if changes != (request.Action == "apply" || request.Action == "replace") {
					return nil, sidecar.ErrMailRecordsApproval
				}
				var local any
				var err error
				if changes {
					owner, ok := target.(urMailFlagsTarget)
					pid := urCallPid(call)
					if !call.Confirmed || !ok || pid <= 0 {
						return nil, sidecar.ErrMailRecordsApproval
					}
					local, err = owner.mailFlagsClient(ctx, request.Network, pid)
				} else {
					local, err = host.mailClient(request.Network)
				}
				if err != nil {
					return nil, err
				}
				client, ok := local.(urMailRecordsClient)
				if !ok {
					return nil, sidecar.ErrMailUnbound
				}
				return client.MailRecords(ctx, request)
			},
		})
	}
	return methods
}

// The status line includes a replacement awaiting its separate approval.
func urMailFixCount(answer *sidecar.MailRecords) int {
	count := len(answer.Fixes)
	for _, domain := range answer.Domains {
		for _, record := range domain.Records {
			if record.Replacement != "" {
				count++
			}
		}
	}
	return count
}

// Doctor reports the owner's data separately and never starts a daemon.
func (self *urDoctor) mailRecords(ctx context.Context) []urDoctorFinding {
	reply := &sidecar.MailRecords{}
	if self.query(ctx, urMethodMailRecords, reply) == nil && urMailFixCount(reply) > 0 {
		return []urDoctorFinding{urDoctorNote("data, not doctor's: ur mail records fix")}
	}
	return nil
}

// What a record's state is called, in the words of the apps' page of mail records. A newer daemon's state shows its id.
func urMailRecordStateText(state string) string {
	switch state {
	case "wrong":
		return "unexpected value"
	case "propagating":
		return "waiting for DNS"
	case "unreachable":
		return "DNS was unreachable"
	case "bogus":
		return "DNSSEC validation failed"
	case "by_design", "note":
		return "no action needed"
	}
	return sidecar.HarnessSanitizeLine(state)
}

// What a domain's records ask of the person, and which device can do it.
func urMailDomainPromptText(domain *sidecar.MailDomain) string {
	switch domain.Prompt {
	case "hidden":
		return "nothing to fix"
	case "fix":
		return "needs a fix"
	case "another_device":
		if domain.Device == "" {
			return "another of your devices can fix this"
		}
		return "open URnetwork on " + sidecar.HarnessSanitizeLine(domain.Device) + " to restore its key"
	case "ask_admin":
		return "an Owner or Admin can fix this"
	case "ours":
		return "we're fixing this, nothing for you to do"
	}
	return sidecar.HarnessSanitizeLine(domain.Prompt)
}

// One record as it has to be: a line for each value that it needs, the name, type and state first, so that each line is
// what a person sets at their DNS host. What is there instead stands under it.
func printUrMailRecord(cli *urCli, row *sidecar.MailRecord) {
	head := fmt.Sprintf("  %s %s  %s", sidecar.HarnessSanitizeLine(row.Owner), sidecar.HarnessSanitizeLine(row.Type), urMailRecordStateText(row.State))
	if row.Want == "" {
		cli.printf("%s\n", head)
	}
	for _, value := range urMailRecordValues(row.Want) {
		cli.printf("%s  %s\n", head, value)
	}
	if row.State != "ok" && row.Have != row.Want {
		for _, value := range urMailRecordValues(row.Have) {
			cli.printf("    found now: %s\n", value)
		}
	}
}

// A record's values, one a line in the daemon's and the server's answers.
func urMailRecordValues(text string) []string {
	values := []string{}
	for value := range strings.SplitSeq(text, "\n") {
		if value = sidecar.HarnessSanitizeLine(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

// Print DNS values as untrusted terminal text. The authenticated daemon
// rereads each preview on apply, so a stale answer has no effect.
func runUrMailRecords(ctx context.Context, cli *urCli, options docopt.Opts) error {
	fix := urOptionBool(options, "fix")
	yes, dry := urOptionBool(options, "--yes"), urOptionBool(options, "--dry-run")
	if err := urInstallCheckCaller(ctx, cli, yes, dry); err != nil {
		return err
	}
	request := &sidecar.MailRecordsRequest{Network: urOptionString(options, "--network"), Action: "read"}
	if fix {
		request.Action = "preview"
	} else if urOptionBool(options, "--check") {
		request.Action = "check"
	}
	result := &sidecar.MailRecords{}
	if err := cli.callDaemon(ctx, urMethodMailRecords, request, false, result); err != nil {
		return err
	}
	if len(result.Domains) == 0 {
		cli.printf("No mail records have been checked yet.\n")
	}
	var replacements []*sidecar.MailRecord
	for _, domain := range result.Domains {
		if !fix {
			cli.printf("%s  %s\n", sidecar.HarnessSanitizeLine(domain.Domain), urMailDomainPromptText(domain))
		}
		for _, row := range domain.Records {
			if row.Replacement != "" {
				replacements = append(replacements, row)
			}
			if !fix {
				printUrMailRecord(cli, row)
			}
		}
	}
	if !fix {
		return nil
	}
	if urMailFixCount(result) == 0 {
		cli.printf("No fixes are available on this device.\n")
		return nil
	}
	for _, line := range result.Fixes {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	for _, row := range replacements {
		cli.printf("Separate approval required for %s %s\n  %s → %s\n", sidecar.HarnessSanitizeLine(row.Owner), sidecar.HarnessSanitizeLine(row.Type), sidecar.HarnessSanitizeLine(row.Have), sidecar.HarnessSanitizeLine(row.Want))
	}
	if dry {
		return nil
	}
	apply := func(action, preview string) error {
		if preview == "" {
			return sidecar.ErrMailRecordsApproval
		}
		change := &sidecar.MailRecordsRequest{Action: action, Network: request.Network, Preview: preview}
		if err := cli.callDaemon(ctx, urMethodMailRecordsFix, change, true, &sidecar.MailRecords{}); err != nil {
			return err
		}
		cli.printf("Checking your mail records. Copy any customer DNS changes at your DNS host.\n")
		return nil
	}
	if len(result.Fixes) > 0 {
		prompt := fmt.Sprintf("Apply these %d fixes?", len(result.Fixes))
		if len(result.Fixes) == 1 {
			prompt = "Apply this fix?"
		}
		approved, err := urInstallConfirm(cli, yes, prompt)
		if err != nil {
			return err
		}
		if !approved {
			cli.printf("Nothing changed.\n")
			return nil
		}
		if err := apply("apply", result.Preview); err != nil {
			return err
		}
	}
	for _, row := range replacements {
		if yes {
			cli.printf("Run ur mail records fix at a terminal to approve a key replacement.\n")
			continue
		}
		approved, err := confirmOnTty(cli, "Replace the key at "+sidecar.HarnessSanitizeLine(row.Owner)+" with this device's key?")
		if err != nil {
			return err
		}
		if approved {
			if err := apply("replace", row.Replacement); err != nil {
				return err
			}
		}
	}
	return nil
}
