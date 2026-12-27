// ur admin record new (§7.5; owner decision 303): a new team record, once a person deleted the Team's or none was ever
// filed. A Team may decline its record by deleting it, and no device files another unasked, so this is the one way back;
// it is also the way on from a record whose creator's device died before it passed the record's first key on, which no
// device can finish: a person deletes that one (ur evs delete) and has this device file the next.
//
// The method is a Confirm one and signs with the person's yes on the terminal, so no harness, tool or hook reaches it.

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control method ur admin record new calls.
const urMethodAdminRecordNew = "admin.record.new"

var _ = registerUrAdminPart(&urAdminPart{
	word:  "record",
	usage: []string{"  ur admin record new [--network=<network>]"},
	run:   runUrAdminRecord,
})

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminRecordMethods)
}

// What the method acts on: a target hosting a Sidecar with an evs client, of the network a call names (namedSidecar).
type urAdminRecordTarget interface {
	fileNewTeamRecord(ctx context.Context, network string) (sidecar.Id, error)
}

func (self *urDaemonNetwork) fileNewTeamRecord(ctx context.Context, network string) (sidecar.Id, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return sidecar.Id{}, err
	}
	// before the log is read nobody knows whether a team record stands, and a person who stopped the wait files none
	if err := awaitUrStanding(ctx, running, defaultUrMountSettings().StandTimeout); err != nil {
		return sidecar.Id{}, err
	}
	client, err := self.evsClientOf(network)
	if err != nil {
		return sidecar.Id{}, err
	}
	return running.FileNewTeamRecord(ctx, client, running.ConfirmedStatements(self.presenceCheck(ctx, running)))
}

// admin.record.new's answer.
type urAdminRecordReply struct {
	RepoId sidecar.Id `json:"repo_id"`
	// RepoId was filed and is not ready yet: what the daemon says of that, empty for one that is.
	Unfinished string `json:"unfinished,omitempty"`
}

func urAdminRecordMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	records, ok := target.(urAdminRecordTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodAdminRecordNew,
		Confirm: true,
		// it waits for the log and for the person's presence, and a record once filed is placed though its caller left
		Finishes: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			repoId, err := records.fileNewTeamRecord(ctx, params.Network)
			if errors.Is(err, sidecar.ErrTeamRecordStands) {
				// said here, since a command reads the daemon's error as text alone
				return nil, fmt.Errorf("%w; ur evs delete declines it", err)
			}
			if errors.Is(err, sidecar.ErrTeamRecordUnfinished) {
				return &urAdminRecordReply{RepoId: repoId, Unfinished: err.Error()}, nil
			}
			if err != nil {
				return nil, err
			}
			return &urAdminRecordReply{RepoId: repoId}, nil
		},
	}}
}

func runUrAdminRecord(ctx context.Context, cli *urCli, options docopt.Opts) error {
	yes, err := confirmOnTty(cli, "file a new team record? Approvals, changes and costs of every member's runs go to it from now on, "+
		"and Owners, Admins and auditors read them")
	if err != nil {
		return err
	}
	if !yes {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urAdminRecordReply{}
	if err := cli.awaitDaemon(ctx, urMethodAdminRecordNew, &urNetworkParams{Network: urOptionString(options, "--network")}, true, reply); err != nil {
		return err
	}
	cli.printf("the team record is %s\n", reply.RepoId)
	if reply.Unfinished != "" {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(reply.Unfinished))
	}
	return nil
}
