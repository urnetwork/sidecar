// ur evs reseed (EVSB-M2-20; §11.13's re-seed row, §19.10's repos step; QD-725): after a site loss, while the operator
// runs evs with reseed on, a repo admin sends this device's mirror of a repo back to evs, as its devices signed it and
// never re-signed (sidecar.EvsRepo.Reseed): the ERASEs first, each ref's history in version order, the slots last.
//
//	ur evs reseed <repo_id> [--place] [--incident=<id>] [--sign] [--network=<network>]
//	ur evs reseed (--network | --network=<network>) --incident=<id> [--sign]
//
// --network names the network, and may stand bare for the only one hosted where no repo is named. With no repo it does
// this device's whole part (sidecar.Sidecar.ReseedNetwork): its kept run of the network's log goes to
// api first, which resumes the log once devices of two members agree. Then an admin's device places and sends back the
// config repo and every other repo it administers and mirrors, and publishes the base that resumes the log. A member
// runs it again until it says that the network is back.
//
// --place runs the repo's groups step first (§19.10's groups row; sidecar.EvsRepo.ReseedPlace; QD-1062), which the
// repo's first admin device to reach the new site runs once: the repo is placed afresh, its group re-formed from this
// device's keychain, and the repo activated, a repo this device's state shows restored being sent its restore first.
// A repo whose newest RepoDelete stands unrestored is created deleted instead, only its group's form and ladder
// return, and nothing activates it: it takes its history back while deleted and stays so until it is restored, by
// `ur evs restore` on any admin's device or by taskworker's reconciler, after which this device's own group client
// finishes its group, the rotation and the members' return, from the keychain's record at its next sync once gkm
// takes them (QD-1143), with nothing to run here again. A repo past its restore window is refused there, and nothing
// is walked. Where another admin's device placed the repo first, this one goes straight on to its walk. The line the
// step prints says which of these it did, and the mend it made where evs placed repo/ otherwise than this device's
// state shows (sidecar.EvsReseedPlaced.Mended).
//
// --sign also signs and files an EvsReseed over each ref's returned head, naming the recovery by --incident: the
// admin's statement that the history evs now serves is all that survived, under which a device pinned above it accepts
// the shorter history as a loss. It is a statement in the admin's name, so the command asks on the terminal first and
// its method is a Confirm one, never run through MCP.
//
// What it prints is counts and opaque ids: each ref's version returned of the versions mirrored, why a ref stopped,
// the segments sent and the slots taken, and each slot evs did not take. A version that came back without its content,
// with nothing in its history to explain it, is lost (sidecar.EvsReseedLost), and its line names the file where this
// device can, to the person at the terminal alone. Another device that holds the content can still send it, so a
// re-seed with one is not whole.

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur evs reseed's form that names no network, for the only one hosted: docopt gives an option one arity in a usage, and
// every other form of ur evs gives --network its value.
const urEvsReseedOnlyUsage = "  ur evs reseed --network --incident=<id> [--sign]"

// The control method ur evs reseed calls.
const urMethodEvsReseed = "evs.reseed"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsReseedMethods)
}

// What the reseed method acts on: a target hosting a Sidecar with an evs client, its mirrors and its group client, of
// the network a call names (namedSidecar).
type urEvsReseedTarget interface {
	reseedRepo(ctx context.Context, network string, repoId sidecar.Id, args *sidecar.EvsReseedArgs) (*sidecar.EvsReseedResult, error)
	// The repo's groups step, before its walk.
	reseedPlaceRepo(ctx context.Context, network string, repoId sidecar.Id) (*sidecar.EvsReseedPlaced, error)
	// The device's part for its whole network.
	reseedNetwork(ctx context.Context, network string, incidentId sidecar.Id, sign bool) (*sidecar.SidecarNetworkReseedResult, error)
}

// The named network's re-seed of the repo from this device's mirror.
func (self *urDaemonNetwork) reseedRepo(ctx context.Context, network string, repoId sidecar.Id, args *sidecar.EvsReseedArgs) (*sidecar.EvsReseedResult, error) {
	client, err := self.evsClientOf(network)
	if err != nil {
		return nil, err
	}
	// evs says first what it has of the repo, so that nothing deleted there for good goes back
	return sidecar.NewStorageRecoverDeviceRepos(client, nil).Reseed(ctx, repoId, args)
}

// The named network's groups step of the repo: placed through its evs client, its group re-formed by its group
// client, which is asked for before anything is sent, so a device that holds no key client places nothing.
func (self *urDaemonNetwork) reseedPlaceRepo(ctx context.Context, network string, repoId sidecar.Id) (*sidecar.EvsReseedPlaced, error) {
	client, err := self.evsClientOf(network)
	if err != nil {
		return nil, err
	}
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		return nil, err
	}
	group, err := clients.groupClient()
	if err != nil {
		return nil, err
	}
	return client.Repo(repoId).ReseedPlace(ctx, &sidecar.EvsReseedPlaceArgs{ReformGroup: group.ReformGroup})
}

// The named network's re-seed from this device: its log's run, then the repos it administers and mirrors.
func (self *urDaemonNetwork) reseedNetwork(ctx context.Context, network string, incidentId sidecar.Id, sign bool) (*sidecar.SidecarNetworkReseedResult, error) {
	client, err := self.evsClientOf(network)
	if err != nil {
		return nil, err
	}
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		return nil, err
	}
	group, err := clients.groupClient()
	if err != nil {
		return nil, err
	}
	return running.ReseedNetwork(ctx, &sidecar.SidecarNetworkReseedArgs{
		IncidentId: incidentId, Origin: sidecar.SidecarActConfirmed, Evs: client, ReformGroup: group.ReformGroup, SignReseed: sign,
	})
}

// evs.reseed's params.
type urEvsReseedParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	RepoId  string `json:"repo_id,omitempty"`
	// Every repo and the log, instead of one repo.
	Whole    bool   `json:"whole,omitempty"`
	Place    bool   `json:"place,omitempty"`
	Incident string `json:"incident,omitempty"`
	Sign     bool   `json:"sign,omitempty"`
}

// evs.reseed's answer: what ur prints, a line each, whether everything the mirror holds went with nothing lost, and how
// many versions are lost where all else went.
type urEvsReseedReply struct {
	Lines     []string `json:"lines"`
	Whole     bool     `json:"whole"`
	LostCount uint64   `json:"lost_count,omitempty"`
}

// What the command ends with, nil for a whole re-seed.
func (self *urEvsReseedReply) err() error {
	switch {
	case self.Whole:
		return nil
	case self.LostCount != 0:
		return fmt.Errorf("all that this device holds is back, and %s", urEvsReseedLostWords(self.LostCount))
	}
	return errors.New("the re-seed is partial")
}

// How many versions came back without their content, in words.
func urEvsReseedLostWords(count uint64) string {
	if count == 1 {
		return "1 version of a file came back without its content"
	}
	return fmt.Sprintf("%d versions of files came back without their content", count)
}

// A ref's versions that came back without their content, a line each.
func urEvsReseedLostLines(ref *sidecar.EvsReseedRef) []string {
	lines := []string{}
	for _, lost := range ref.Lost {
		name := lost.Path
		if name == "" {
			name = fmt.Sprintf("a file this device can't name (%x)", lost.TokenPath.Bytes())
		}
		lines = append(lines, fmt.Sprintf("    lost: version %d of %s: %s", lost.PathVersion, name, lost.Words()))
	}
	if uint64(len(ref.Lost)) < ref.LostCount {
		lines = append(lines, fmt.Sprintf("    lost: %d more", ref.LostCount-uint64(len(ref.Lost))))
	}
	return lines
}

// A groups step's result as a line: what it did, its restore and its mend among them.
func urEvsReseedPlacedLine(repoId sidecar.Id, placed *sidecar.EvsReseedPlaced) string {
	// what comes of a repo placed as deleted once it is restored, which nothing here runs
	afterRestore := "after which this device finishes its group at its next sync"
	switch {
	case placed.PlacedByAnother:
		return fmt.Sprintf("repo %s: placed by another admin's device, which re-forms its group", repoId)
	case placed.Deleted && placed.Mended:
		return fmt.Sprintf("repo %s: placed as deleted, a DELETE mending a place that left repo/ keying, its group's form and ladder returned; it stays deleted until its restore, %s", repoId, afterRestore)
	case placed.Deleted:
		return fmt.Sprintf("repo %s: placed as deleted, its group's form and ladder returned; it stays deleted until its restore, %s", repoId, afterRestore)
	case placed.Restored && placed.Mended:
		return fmt.Sprintf("repo %s: placed and restored, its restore mending a place that left repo/ deleted, its group re-formed, active", repoId)
	case placed.Restored:
		return fmt.Sprintf("repo %s: placed afresh as restored, its group re-formed, active", repoId)
	}
	return fmt.Sprintf("repo %s: placed afresh, its group re-formed, active", repoId)
}

// A re-seed's result as lines.
func urEvsReseedLines(repoId sidecar.Id, result *sidecar.EvsReseedResult) []string {
	lines := []string{fmt.Sprintf("repo %s: %d refs, %d segments sent, %d slots taken", repoId, len(result.Refs), result.SegmentCount, result.SlotCount)}
	for _, ref := range result.Refs {
		line := fmt.Sprintf("  ref %s: version %d of %d", ref.RefId, ref.Version, ref.MirrorVersion)
		if ref.Stopped != nil {
			line += fmt.Sprintf(", stopped: %v", ref.Stopped)
		}
		switch {
		case ref.Filed:
			line += ", EvsReseed filed"
		case ref.FileError != nil:
			line += fmt.Sprintf(", EvsReseed not filed: %v", ref.FileError)
		}
		if ref.EndError != nil {
			line += fmt.Sprintf(", what of it is lost is not known: %v", ref.EndError)
		}
		lines = append(lines, line)
		lines = append(lines, urEvsReseedLostLines(ref)...)
	}
	if 0 < result.LackingCount {
		lines = append(lines, fmt.Sprintf("  %d segments of files that keep no old versions are not in this mirror, and went unsent", result.LackingCount))
	}
	for _, slot := range result.Slots {
		if slot.Refused == nil {
			lines = append(lines, fmt.Sprintf("  slot %s: not sent, no returned version names it", slot.SlotId))
			continue
		}
		lines = append(lines, fmt.Sprintf("  slot %s: not taken: %v", slot.SlotId, slot.Refused))
	}
	switch {
	case result.Whole():
	case result.Returned() && 0 < result.LostCount():
		lines = append(lines, urEvsReseedLostWords(result.LostCount())+"; another device that mirrors the repo may still hold it: run this there")
	default:
		lines = append(lines, "the re-seed is partial; run it again once what stopped it is mended")
	}
	return lines
}

// A network's re-seed as lines.
func urEvsReseedNetworkLines(result *sidecar.SidecarNetworkReseedResult) []string {
	switch {
	case result.NotUploader:
		return []string{"this device may not help to bring the log back; run this on a full member's device"}
	case result.LogWaiting && result.Log != nil && result.Log.StoppedAt != 0:
		return []string{fmt.Sprintf("the log is sent; devices of two members do not agree at position %d yet, so nothing else is sent", result.Log.StoppedAt)}
	case result.LogWaiting:
		return []string{"the log is sent; it waits for a device of another member, or for an admin's device with the config, so nothing else is sent; run this again after theirs"}
	}
	lines := []string{"the log is back"}
	for _, repo := range result.Repos {
		if repo.Placed != nil {
			lines = append(lines, urEvsReseedPlacedLine(repo.RepoId, repo.Placed))
		}
		if repo.Reseeded != nil {
			lines = append(lines, urEvsReseedLines(repo.RepoId, repo.Reseeded)...)
		}
		if repo.Err != nil {
			lines = append(lines, fmt.Sprintf("repo %s: stopped: %v", repo.RepoId, repo.Err))
		}
	}
	switch {
	case result.ResumeErr != nil:
		lines = append(lines, fmt.Sprintf("the log did not resume: %v", result.ResumeErr))
	case result.Resumed != nil:
		lines = append(lines, fmt.Sprintf("the network goes on at position %d", result.Resumed.GetVersion()))
	}
	return lines
}

// The reseed method over target, when it hosts a Sidecar: a Confirm one, since it writes to evs in the admin's name.
func urEvsReseedMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	reseeds, ok := target.(urEvsReseedTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodEvsReseed,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEvsReseedParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			if params.Whole {
				incidentId, err := sidecar.ParseId(params.Incident)
				if err != nil {
					return nil, errors.New("a network's re-seed names its recovery: no incident id")
				}
				result, err := reseeds.reseedNetwork(ctx, params.Network, incidentId, params.Sign)
				if result == nil {
					return nil, err
				}
				reply := &urEvsReseedReply{Lines: urEvsReseedNetworkLines(result), Whole: err == nil && result.Whole()}
				if err == nil {
					reply.LostCount = result.LostCount()
				}
				if err != nil {
					reply.Lines = append(reply.Lines, fmt.Sprintf("the re-seed ended early: %v", err))
				}
				return reply, nil
			}
			repoId, err := sidecar.ParseId(params.RepoId)
			if err != nil {
				return nil, errors.New("no repo id")
			}
			if params.Sign && params.Incident == "" {
				return nil, errors.New("an EvsReseed names its recovery: no incident")
			}
			placedLines := []string{}
			if params.Place {
				// the groups step first: a repo it could not place, re-form or activate is not walked
				placed, err := reseeds.reseedPlaceRepo(ctx, params.Network, repoId)
				if err != nil {
					return nil, fmt.Errorf("the repo's place: %w", err)
				}
				placedLines = append(placedLines, urEvsReseedPlacedLine(repoId, placed))
			}
			result, err := reseeds.reseedRepo(ctx, params.Network, repoId, &sidecar.EvsReseedArgs{IncidentId: []byte(params.Incident), SignReseed: params.Sign})
			if result == nil {
				return nil, err
			}
			reply := &urEvsReseedReply{Lines: append(placedLines, urEvsReseedLines(repoId, result)...), Whole: err == nil && result.Whole()}
			if err == nil && result.Returned() {
				reply.LostCount = result.LostCount()
			}
			if err != nil {
				// what went before the walk ended is still what evs now holds
				reply.Lines = append(reply.Lines, fmt.Sprintf("the re-seed ended early: %v", err))
			}
			return reply, nil
		},
	}}
}

// ur evs reseed: the repo, a yes on the terminal, then the walk.
func runUrEvsReseed(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urEvsReseedParams{
		// bare, --network is no text: the only network hosted
		Network: urOptionString(options, "--network"), Place: urOptionBool(options, "--place"),
		Incident: urOptionString(options, "--incident"), Sign: urOptionBool(options, "--sign"),
	}
	question := "send back this device's copy of the network's log and of every repo it administers"
	repoIdText := urOptionString(options, "<repo_id>")
	if params.Whole = repoIdText == ""; params.Whole {
		if _, err := sidecar.ParseId(params.Incident); err != nil {
			return errors.New("a network's re-seed needs --incident, the recovery's id")
		}
	} else {
		repoId, err := sidecar.ParseId(repoIdText)
		if err != nil {
			return fmt.Errorf("not a repo id: %w", err)
		}
		params.RepoId = repoId.String()
		question = fmt.Sprintf("send this device's mirror of %s back to evs", repoId)
		if params.Place {
			question = fmt.Sprintf("place %s afresh on evs, re-form its group, and send this device's mirror of it back", repoId)
		}
	}
	if params.Sign && params.Incident == "" {
		return errors.New("--sign needs --incident, the recovery the EvsReseed names")
	}
	if params.Sign {
		question += fmt.Sprintf(", and sign that what returns is all that survived incident %s", params.Incident)
	}
	question += "?"
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing sent\n")
		return nil
	}
	reply := &urEvsReseedReply{}
	if err := cli.callDaemon(ctx, urMethodEvsReseed, params, true, reply); err != nil {
		return err
	}
	for _, line := range reply.Lines {
		cli.printf("%s\n", line)
	}
	return reply.err()
}
