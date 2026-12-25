// ur admin directory new (§8.8, §16.11; §10.8's KF1): a new Team directory, once a person deleted the Team's or none was
// ever filed. No device files another unasked, and one whose creator's device died before it passed the directory's first
// key on can be finished by no device: a person deletes that one (ur evs delete) and has this device file the next. What
// the deleted one held is gone, the marks that kept repos private among it, so no device announces a repo made before
// the new one until a person does (ur directory announce repo).
//
// The method is a Confirm one and signs with the person's yes on the terminal, so no harness, tool or hook reaches it.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The control method ur admin directory new calls.
const urMethodAdminDirectoryNew = "admin.directory.new"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminDirectoryNewMethods)
}

// What the method acts on: a target hosting a Sidecar with an evs client.
type urAdminDirectoryNewTarget interface {
	fileNewTeamDirectory(ctx context.Context) (sidecar.Id, error)
}

func (self *urDaemonNetwork) fileNewTeamDirectory(ctx context.Context) (sidecar.Id, error) {
	running, err := self.onlySidecar()
	if err != nil {
		return sidecar.Id{}, err
	}
	// before the log is read nobody knows whether a directory stands
	awaitUrStanding(ctx, running, defaultUrMountSettings().StandTimeout)
	client, err := self.evsClient()
	if err != nil {
		return sidecar.Id{}, err
	}
	statements, err := self.confirmedStatements()
	if err != nil {
		return sidecar.Id{}, err
	}
	return running.FileNewTeamDirectory(ctx, client, statements)
}

// admin.directory.new's answer.
type urAdminDirectoryNewReply struct {
	RepoId sidecar.Id `json:"repo_id"`
	// RepoId was filed and is not ready yet: what the daemon says of that, empty for one that is.
	Unfinished string `json:"unfinished,omitempty"`
}

func urAdminDirectoryNewMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	directories, ok := target.(urAdminDirectoryNewTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodAdminDirectoryNew,
		Confirm: true,
		// it waits for the log and for the person's presence, and a directory once filed is placed though its caller left
		Finishes: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			repoId, err := directories.fileNewTeamDirectory(ctx)
			if errors.Is(err, sidecar.ErrTeamDirectoryStands) {
				// said here, since a command reads the daemon's error as text alone
				return nil, fmt.Errorf("%w; ur evs delete deletes it", err)
			}
			if errors.Is(err, sidecar.ErrTeamDirectoryUnfinished) {
				return &urAdminDirectoryNewReply{RepoId: repoId, Unfinished: err.Error()}, nil
			}
			if err != nil {
				return nil, err
			}
			return &urAdminDirectoryNewReply{RepoId: repoId}, nil
		},
	}}
}

func runUrAdminDirectoryNew(ctx context.Context, cli *urCli) error {
	yes, err := confirmOnTty(cli, "file a new team directory? Every member's devices announce their runs, workers and repos in it from now on. "+
		"Repos made before it are not announced until a person does it, ur directory announce repo")
	if err != nil {
		return err
	}
	if !yes {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urAdminDirectoryNewReply{}
	if err := cli.awaitDaemon(ctx, urMethodAdminDirectoryNew, nil, true, reply); err != nil {
		return err
	}
	cli.printf("the team directory is %s\n", reply.RepoId)
	if reply.Unfinished != "" {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(reply.Unfinished))
	}
	return nil
}
