// ur record attest (RECORD.md section 11; Q-RECORD-7, owner decision 453).
//
//	ur record attest --statement=<statement> --commit=<oid>... [--repo=<repo_id>] [--note=<note>] [--network=<network>]
//
// A person's signed statement that they reviewed, tested or approved the commits they name. It goes in their vault
// and, in a team, in the team record. The command shows the statement on the terminal and files it only on a yes there.
// The daemon refuses a caller with a harness process among its ancestors, by the pid it read off the socket, and no
// MCP tool reaches it. It is no approval in the sense of `ur approve`: it lets nothing run and binds no merge, and what
// the terminal says keeps to that.
//
// A statement is an entry its person confirmed, so where the member has no vault yet the yes makes it, as an install's
// does (§11.12, cmd_install_vault.go): on a network whose devices all run ur nothing else would, and the statement would
// wait in this device's spool. Only a statement the record took asks for the vault, in a call of its own once the
// terminal has said so: a refused caller makes none, and a vault that is slow to stand hides no statement.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control method ur record attest calls.
const urMethodRecordAttest = "record.attest"

// What the terminal says above the question of a statement's vault, since the yes covers it.
const urRecordAttestVaultLine = "It goes in your network's vault, which your yes makes if you have none."

func init() {
	registerUrRecordPart(&urRecordPart{
		word:  "attest",
		usage: []string{"  ur record attest --statement=<statement> --commit=<oid>... [--repo=<repo_id>] [--note=<note>] [--network=<network>]"},
		run:   runUrRecordAttest,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordAttestMethods)
}

// What a person states, as the method takes it.
type urRecordAttestParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	// reviewed, tested or approved
	Statement string      `json:"statement"`
	Commits   []string    `json:"commits"`
	RepoId    *sidecar.Id `json:"repo_id,omitempty"`
	Note      string      `json:"note,omitempty"`
}

// One entry the statement was filed as.
type urRecordAttestEntry struct {
	LogId   sidecar.Id `json:"log_id"`
	EntryId sidecar.Id `json:"entry_id"`
	// Sealed once the daemon is unlocked or the log takes entries: it has no id yet.
	Spooled bool `json:"spooled,omitempty"`
}

// The entries filed: the vault's, then in a team the team record's.
type urRecordAttestReply struct {
	Entries []*urRecordAttestEntry `json:"entries"`
}

// What the attest method acts on: a daemon target that runs a Sidecar's record. pid is the caller's, as the daemon
// read it.
type urRecordAttestTarget interface {
	recordAttest(ctx context.Context, params *urRecordAttestParams, pid int, confirmed bool) (*urRecordAttestReply, error)
}

func (self *urDaemonNetwork) recordAttest(ctx context.Context, params *urRecordAttestParams, pid int, confirmed bool) (*urRecordAttestReply, error) {
	// before the log is read this device is no member's as far as it knows, and the statement would be refused
	running, record, err := self.standingRecordOf(ctx, params.Network)
	if err != nil {
		return nil, err
	}
	statement, err := sidecar.ParseRecordStatement(params.Statement)
	if err != nil {
		return nil, err
	}
	refs, err := record.Attest(ctx, &sidecar.RecordAttestArgs{
		Statement: statement, Commits: params.Commits, RepoId: params.RepoId, Note: params.Note,
		Confirmed: confirmed, HarnessAncestor: running.HarnessAncestor(ctx, pid),
	})
	if err != nil {
		return nil, err
	}
	reply := &urRecordAttestReply{Entries: []*urRecordAttestEntry{}}
	for _, ref := range refs {
		// one entry a log: a team's statement is followed by the vault's copy of what the team record took
		if slices.ContainsFunc(reply.Entries, func(held *urRecordAttestEntry) bool { return held.LogId == ref.LogId }) {
			continue
		}
		reply.Entries = append(reply.Entries, &urRecordAttestEntry{LogId: ref.LogId, EntryId: ref.EntryId, Spooled: ref.Spooled})
	}
	return reply, nil
}

// The attest method over target, when it runs a Sidecar's record.
func urRecordAttestMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	attestations, ok := target.(urRecordAttestTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodRecordAttest,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urRecordAttestParams{}
			if err := decodeUrParams(call, params); err != nil || params.Statement == "" || len(params.Commits) == 0 {
				return nil, errors.New("an attestation takes a statement and its commits")
			}
			return attestations.recordAttest(ctx, params, urCallPid(call), call.Confirmed)
		},
	}}
}

// Shows the statement, asks, then has the daemon file it.
func runUrRecordAttest(ctx context.Context, cli *urCli, options docopt.Opts) error {
	statement, err := sidecar.ParseRecordStatement(urOptionString(options, "--statement"))
	if err != nil {
		return err
	}
	params := &urRecordAttestParams{
		Network: urOptionString(options, "--network"), Statement: statement.String(), Commits: urOptionStrings(options, "--commit"), Note: urOptionString(options, "--note"),
	}
	if repo := urOptionString(options, "--repo"); repo != "" {
		repoId, err := parseUrRecordId(repo)
		if err != nil {
			return err
		}
		params.RepoId = &repoId
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "You state that you %s:\n", statement)
	for _, commit := range params.Commits {
		fmt.Fprintf(tty, "  commit %s\n", strconv.Quote(commit))
	}
	if params.RepoId != nil {
		fmt.Fprintf(tty, "  in repo %s\n", *params.RepoId)
	}
	if params.Note != "" {
		fmt.Fprintf(tty, "  note: %s\n", strconv.Quote(params.Note))
	}
	fmt.Fprintf(tty, "This device signs it, and your record keeps it. It shows that you said so. It approves no action and merges nothing.\n")
	fmt.Fprintf(tty, "%s\n", urRecordAttestVaultLine)
	tty.Close()
	confirmed, err := confirmOnTty(cli, "File this statement in your name?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was stated\n")
		return nil
	}
	filed := &urRecordAttestReply{}
	if err := cli.callDaemon(ctx, urMethodRecordAttest, params, true, filed); err != nil {
		return err
	}
	places := []string{}
	for _, entry := range filed.Entries {
		if entry.Spooled {
			places = append(places, "waiting on this device to be sealed")
			continue
		}
		places = append(places, fmt.Sprintf("entry %s of log %s", entry.EntryId, entry.LogId))
	}
	cli.printf("stated: %s, %d commits; %s\n", statement, len(params.Commits), strings.Join(places, ", "))
	if !slices.ContainsFunc(filed.Entries, func(entry *urRecordAttestEntry) bool { return entry.Spooled }) {
		return nil
	}
	// the statement is kept whatever becomes of the vault, so a failure here is told and is not the command's
	reply, err := urRunningDaemonVault(ctx, cli, params.Network)
	if err != nil {
		reply = &urRecordVaultReply{Problem: err.Error()}
	}
	if reply.Problem != "" {
		cli.printf("your vault is not made yet, so the statement waits on this device: %s\n", sidecar.HarnessSanitizeLine(reply.Problem))
	}
	return nil
}
