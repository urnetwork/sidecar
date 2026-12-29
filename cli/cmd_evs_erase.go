// ur evs erase and ur evs erasures (§11.12's file and holders rows; STORE-4): one file's content destroyed for good, and
// who may still hold a copy of what was erased.
//
//	ur evs erase <repo_id> <path> [--ref=<ref>] [--dry-run] [--network=<network>]
//	ur evs erasures <repo_id> [--json] [--network=<network>]
//
//	erase     previews what the erasure destroys and which devices would keep a copy until they next sync, then asks on
//	          the controlling terminal for the path and for the word erase, and erases what was previewed: a write that
//	          landed since refuses it and changes nothing. A file removed before is erased by its path too, which also
//	          finishes at once an erasure cut off part way, which this device's daemon else carries on by itself. --dry-run
//	          prints the preview and stops. No option answers either question, so no script confirms one
//	erasures  each erasure of the repo, a file's by its path: its state, when and by which device, and each device that
//	          had access and is not known to have synced since, with the copies no device reports named below them; and
//	          this device's own that have destroyed nothing yet, with the next try
//
// Both erase methods refuse a caller with a harness process among its ancestors, by the pid the daemon read off the
// socket, erase is a Confirm method, and no MCP tool reaches either (§16.6). The root erases and derives
// (evs_file_erase.go, evs_erase_holders.go). Paths are the person's own and go only between ur and its daemon on this
// device (I-13).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods these parts call.
const (
	urMethodEvsErasePreview = "evs.erase.preview"
	urMethodEvsErase        = "evs.erase"
	urMethodEvsErasures     = "evs.erasures"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsEraseMethods)
}

// A caller an agent runs under.
var errUrEvsEraseHarness = errors.New("an erasure is a person's own act: run ur evs erase outside an agent's session")

// What the three methods ask: the repo; the file by its ref and path for a preview; and for an erasure, the preview,
// with what the person typed.
type urEvsEraseParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network     string `json:"network,omitempty"`
	RepoId      string `json:"repo_id"`
	Ref         string `json:"ref,omitempty"`
	Path        string `json:"path,omitempty"`
	PreviewId   string `json:"preview_id,omitempty"`
	ConfirmPath string `json:"confirm_path,omitempty"`
	ConfirmWord string `json:"confirm_word,omitempty"`
}

// A device that may still hold a copy.
type urEvsEraseHolder struct {
	SidecarId string `json:"sidecar_id"`
	// its name in the network's configuration, empty when it has none
	Name string `json:"name,omitempty"`
	// 0 when no sync of its is known
	LastSyncMs int64 `json:"last_sync_ms,omitempty"`
	Removed    bool  `json:"removed,omitempty"`
}

// evs.erase.preview's answer.
type urEvsErasePreviewReply struct {
	PreviewId    string              `json:"preview_id"`
	Path         string              `json:"path"`
	Route        string              `json:"route"`
	Removed      bool                `json:"removed,omitempty"`
	VersionCount int                 `json:"version_count"`
	FreedBytes   uint64              `json:"freed_bytes,omitempty"`
	SealedBytes  uint64              `json:"sealed_bytes,omitempty"`
	Holders      []*urEvsEraseHolder `json:"holders,omitempty"`
}

// One erasure, as evs.erase answers it and evs.erasures lists it.
type urEvsErasure struct {
	ErasureId string `json:"erasure_id"`
	State     string `json:"state"`
	NextTryMs int64  `json:"next_try_ms,omitempty"`
	FinishMs  int64  `json:"finish_ms,omitempty"`
	// evs.erasures' alone
	Path         string              `json:"path,omitempty"`
	ErasedAtMs   int64               `json:"erased_at_ms,omitempty"`
	EraserId     string              `json:"eraser_id,omitempty"`
	EraserName   string              `json:"eraser_name,omitempty"`
	HoldersKnown bool                `json:"holders_known,omitempty"`
	Holders      []*urEvsEraseHolder `json:"holders,omitempty"`
}

// evs.erasures' answer.
type urEvsErasuresReply struct {
	Erasures []*urEvsErasure `json:"erasures"`
	// what no list of devices can name
	UnknownCopies string `json:"unknown_copies"`
}

// What the methods act on: a daemon target that runs a Sidecar. pid is the caller's, as the daemon read it.
type urEvsEraseTarget interface {
	evsErasePreview(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasePreviewReply, error)
	evsErase(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasure, error)
	evsErasures(ctx context.Context, params *urEvsEraseParams) (*urEvsErasuresReply, error)
}

// The repo params name on the hosted client, for a caller no agent runs, with this network's device names.
func (self *urDaemonNetwork) evsEraseRepo(ctx context.Context, params *urEvsEraseParams) (*sidecar.EvsRepo, map[sidecar.Id]string, error) {
	running, err := self.namedSidecar(params.Network)
	if err != nil {
		return nil, nil, err
	}
	_, repo, _, err := urEvsRepoOf(self, &urEvsRepoParams{Network: params.Network, RepoId: params.RepoId})
	if err != nil {
		return nil, nil, err
	}
	names, err := running.ApprovalDeviceNames(ctx)
	if err != nil {
		// a device with no name to show is listed by its id
		names = nil
	}
	return repo, names, nil
}

// Refuses a caller an agent runs under.
func (self *urDaemonNetwork) evsEraseCaller(ctx context.Context, network string, pid int) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return err
	}
	if running.HarnessAncestor(ctx, pid) {
		return errUrEvsEraseHarness
	}
	return nil
}

func (self *urDaemonNetwork) evsErasePreview(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasePreviewReply, error) {
	if err := self.evsEraseCaller(ctx, params.Network, pid); err != nil {
		return nil, err
	}
	repo, names, err := self.evsEraseRepo(ctx, params)
	if err != nil {
		return nil, err
	}
	preview, err := repo.PreviewFileErase(ctx, &sidecar.EvsFileErasePreviewArgs{RefName: urEvsRefName(params.Ref), Path: params.Path})
	if err != nil {
		return nil, err
	}
	return &urEvsErasePreviewReply{
		PreviewId: preview.PreviewId.String(), Path: preview.Path, Route: string(preview.Route), Removed: preview.Removed,
		VersionCount: preview.VersionCount, FreedBytes: preview.FreedBytes, SealedBytes: preview.SealedBytes,
		Holders: urEvsEraseHoldersOf(preview.Holders, names),
	}, nil
}

func (self *urDaemonNetwork) evsErase(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasure, error) {
	if err := self.evsEraseCaller(ctx, params.Network, pid); err != nil {
		return nil, err
	}
	repo, _, err := self.evsEraseRepo(ctx, params)
	if err != nil {
		return nil, err
	}
	previewId, err := sidecar.ParseId(params.PreviewId)
	if err != nil {
		return nil, sidecar.ErrEvsFileErasePreviewMissing
	}
	erased, err := repo.EraseFile(ctx, &sidecar.EvsFileEraseArgs{PreviewId: previewId, ConfirmPath: params.ConfirmPath, ConfirmWord: params.ConfirmWord})
	if err != nil {
		return nil, err
	}
	return &urEvsErasure{
		ErasureId: erased.ErasureId.String(), State: erased.State, NextTryMs: urEvsEraseMs(erased.NextTry), FinishMs: urEvsEraseMs(erased.Finish),
	}, nil
}

func (self *urDaemonNetwork) evsErasures(ctx context.Context, params *urEvsEraseParams) (*urEvsErasuresReply, error) {
	repo, names, err := self.evsEraseRepo(ctx, params)
	if err != nil {
		return nil, err
	}
	erasures, err := repo.Erasures(ctx)
	if err != nil {
		return nil, err
	}
	return urEvsErasuresOf(erasures, names), nil
}

// The erasures as ur lists them.
func urEvsErasuresOf(erasures []*sidecar.SidecarErasure, names map[sidecar.Id]string) *urEvsErasuresReply {
	reply := &urEvsErasuresReply{Erasures: []*urEvsErasure{}, UnknownCopies: sidecar.SidecarErasureUnknownCopies}
	for _, erasure := range erasures {
		listed := &urEvsErasure{
			ErasureId: erasure.ErasureId.String(), State: erasure.State, Path: erasure.Path,
			NextTryMs: urEvsEraseMs(erasure.NextTry), FinishMs: urEvsEraseMs(erasure.Finish), ErasedAtMs: urEvsEraseMs(erasure.ErasedAt),
			HoldersKnown: erasure.HoldersKnown, Holders: urEvsEraseHoldersOf(erasure.Holders, names),
		}
		if erasure.EraserSidecarId != (sidecar.Id{}) {
			listed.EraserId, listed.EraserName = erasure.EraserSidecarId.String(), names[erasure.EraserSidecarId]
		}
		reply.Erasures = append(reply.Erasures, listed)
	}
	return reply
}

// Holders with each device's name.
func urEvsEraseHoldersOf(holders []*sidecar.SidecarErasureHolder, names map[sidecar.Id]string) []*urEvsEraseHolder {
	listed := []*urEvsEraseHolder{}
	for _, holder := range holders {
		listed = append(listed, &urEvsEraseHolder{
			SidecarId: holder.SidecarId.String(), Name: names[holder.SidecarId], LastSyncMs: urEvsEraseMs(holder.LastSync), Removed: holder.Removed,
		})
	}
	return listed
}

// A time in unix milliseconds, 0 for none.
func urEvsEraseMs(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.UnixMilli()
}

// A time as the preview of an erasure has it, which its questions follow.
func urEvsEraseTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05Z")
}

// The erase methods over target, when it runs a Sidecar.
func urEvsEraseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	erases, ok := target.(urEvsEraseTarget)
	if !ok {
		return nil
	}
	method := func(name string, run func(ctx context.Context, params *urEvsEraseParams, pid int) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name: name,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEvsEraseParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return run(ctx, params, urCallPid(call))
			},
		}
	}
	erase := method(urMethodEvsErase, func(ctx context.Context, params *urEvsEraseParams, pid int) (any, error) {
		return erases.evsErase(ctx, params, pid)
	})
	// its search index's rewrite is as long as the index's files that name it
	erase.Confirm, erase.Long = true, true
	return []*sidecar.DaemonMethod{
		method(urMethodEvsErasePreview, func(ctx context.Context, params *urEvsEraseParams, pid int) (any, error) {
			return erases.evsErasePreview(ctx, params, pid)
		}),
		erase,
		method(urMethodEvsErasures, func(ctx context.Context, params *urEvsEraseParams, pid int) (any, error) {
			return erases.evsErasures(ctx, params)
		}),
	}
}

// One device that may still hold a copy, a line, with its time as timeText writes it.
func urEvsEraseHolderLine(holder *urEvsEraseHolder, timeText func(ms int64) string) string {
	line := "  " + holder.SidecarId
	if holder.Name != "" {
		line = "  " + holder.Name + " (" + holder.SidecarId + ")"
	}
	if holder.LastSyncMs == 0 {
		line += ", no sync known"
	} else {
		line += ", last known sync " + timeText(holder.LastSyncMs)
	}
	if holder.Removed {
		line += ", access removed: it will not sync again"
	}
	return line
}

// What an erasure would take, as the person reads it before the questions.
func printUrEvsErasePreview(out io.Writer, preview *urEvsErasePreviewReply) {
	standing := "the file and its history"
	if preview.Removed {
		standing = "the removed file's history"
	}
	fmt.Fprintf(out, "%s: %s, %d version(s), destroyed for good\n", urTypedName(preview.Path), standing, preview.VersionCount)
	if preview.Route == string(sidecar.EvsFileEraseHistory) {
		fmt.Fprintf(out, "no version is served from a few seconds after the erasure; %d bytes are deleted from the store a day later, and %d bytes stay sealed and unserved until the store next compacts them\n",
			preview.FreedBytes, preview.SealedBytes)
	}
	if 0 < len(preview.Holders) {
		fmt.Fprintf(out, "devices that keep a copy, if they opened it, until they next sync:\n")
		for _, holder := range preview.Holders {
			fmt.Fprintln(out, urEvsEraseHolderLine(holder, urEvsEraseTime))
		}
	}
	fmt.Fprintln(out, sidecar.SidecarErasureUnknownCopies)
}

// ur evs erase: see the file header.
func runUrEvsErase(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urEvsEraseParams{
		Network: urOptionString(options, "--network"), RepoId: urOptionString(options, "<repo_id>"), Ref: urHistoryOption(options, "--ref"),
	}
	paths := urOptionStrings(options, "<path>")
	if len(paths) != 1 {
		return errors.New("ur evs erase takes one path")
	}
	params.Path = paths[0]
	preview := &urEvsErasePreviewReply{}
	if err := cli.callDaemon(ctx, urMethodEvsErasePreview, params, false, preview); err != nil {
		return err
	}
	if urOptionBool(options, "--dry-run") {
		printUrEvsErasePreview(cli.printed(), preview)
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrEvsErasePreview(tty, preview)
	tty.Close()
	typed, err := readLineOnTty(cli, "type the file's path to erase it: ")
	if err != nil {
		return err
	}
	if typed != preview.Path && typed != urTypedName(preview.Path) {
		return errors.New("the typed path is not the file's: nothing was erased")
	}
	word, err := readLineOnTty(cli, fmt.Sprintf("this cannot be undone; type %s to go on: ", sidecar.EvsFileEraseConfirmWord))
	if err != nil {
		return err
	}
	if word != sidecar.EvsFileEraseConfirmWord {
		return errors.New("nothing was erased")
	}
	erased := &urEvsErasure{}
	erase := &urEvsEraseParams{
		Network: params.Network, RepoId: params.RepoId, PreviewId: preview.PreviewId, ConfirmPath: preview.Path, ConfirmWord: word,
	}
	if err := cli.awaitDaemon(ctx, urMethodEvsErase, erase, true, erased); err != nil {
		return err
	}
	cli.printf("%s is erased, erasure %s: %s\n", urTypedName(preview.Path), erased.ErasureId, urEvsErasureState(erased))
	cli.printf("ur evs erasures %s lists the devices that have not synced since\n", params.RepoId)
	return nil
}

// An erasure's state in words.
func urEvsErasureState(erasure *urEvsErasure) string {
	switch erasure.State {
	case sidecar.SidecarErasureDone:
		return "done"
	case sidecar.SidecarErasureStalled:
		if erasure.Path == "" {
			// a message's, a card's or a record's: its own feature takes it up from what evs holds, and there is no path to erase
			return "stalled; a device of the person who erased it ends it by itself once one is online, as does any other device that may finish it"
		}
		// an admin's device that lists it takes it up, but for one that destroyed nothing, whose path was written again
		return "stalled; ur evs erasures on a repo admin's device goes on with it; if it stays stalled there, erase the path again, which erases the file there now too"
	case sidecar.SidecarErasureWaiting:
		if erasure.NextTryMs != 0 {
			return "waiting, next try " + sidecar.ToolMillisText(erasure.NextTryMs)
		}
		return "waiting"
	case sidecar.SidecarErasureRewriting:
		if erasure.FinishMs != 0 {
			return "no version is served; the store starts deleting them by " + sidecar.ToolMillisText(erasure.FinishMs)
		}
		return "its content is gone; its search index is being rewritten"
	}
	return erasure.State
}

// ur evs erasures: see the file header.
func runUrEvsErasures(ctx context.Context, cli *urCli, options docopt.Opts) error {
	reply := &urEvsErasuresReply{}
	params := &urEvsEraseParams{Network: urOptionString(options, "--network"), RepoId: urOptionString(options, "<repo_id>")}
	if err := cli.callDaemon(ctx, urMethodEvsErasures, params, false, reply); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		encoded, err := json.Marshal(reply)
		if err != nil {
			return err
		}
		cli.printf("%s\n", encoded)
		return nil
	}
	if len(reply.Erasures) == 0 {
		cli.printf("no erasures\n")
		return nil
	}
	for _, erasure := range reply.Erasures {
		what := "erasure " + erasure.ErasureId
		if erasure.Path != "" {
			what = urTypedName(erasure.Path) + ", " + what
		}
		if erasure.ErasedAtMs != 0 {
			what += ", " + sidecar.ToolMillisText(erasure.ErasedAtMs)
		}
		if erasure.EraserName != "" {
			what += " by " + erasure.EraserName
		} else if erasure.EraserId != "" {
			what += " by sidecar " + erasure.EraserId
		}
		cli.printf("%s: %s\n", what, urEvsErasureState(erasure))
		switch {
		case erasure.ErasedAtMs == 0:
			cli.printf("  its content is not destroyed yet\n")
		case !erasure.HoldersKnown:
			cli.printf("  which devices have synced since is not known now\n")
		case len(erasure.Holders) == 0:
			cli.printf("  every device that could read it has read past the erasure since, and UR deletes its copies there as that sync ends\n")
		default:
			cli.printf("  may still be held by:\n")
			for _, holder := range erasure.Holders {
				cli.printf("  %s\n", urEvsEraseHolderLine(holder, sidecar.ToolMillisText))
			}
		}
	}
	cli.printf("%s\n", reply.UnknownCopies)
	return nil
}
