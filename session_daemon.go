//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's context-history methods (DESIGN-COMPUTE §24.6, §24.7; CTXH-M11-05), by their wire: what `ur harness
// continue` and `ur harness export` call, and a desktop app in remote mode with them (SidecarHarness.Continue and
// ContinuePlan). ur's cli serves them over each network's Sidecar (cli/cmd_harness_history.go), as it serves
// `ur harness show`'s.
//
//	harness.continue_plan  {run, at?, act?, model?, name?}: what continuing or forking the run would take (T10): the
//	                       node, the model, what carries over and whether the run is live; nothing is started
//	harness.continue       the same params: the person's act alone, confirmed and with no harness process among the
//	                       caller's ancestors (§7.10's origin rule), since it starts a run that reads the old one whole
//	                       and spends; answers the new agent, its name and its run
//	harness.export         {run}: the run as Pi's v3 JSONL (session_export_pi.go), confirmed, the runs of a harness among
//	                       the caller's ancestors tainted before anything is read, the export's disclosure entry landed
//	                       before the lines are answered, its addresses and numbers hashed under record.redact.pii
//
// Nothing here carries a secret, so every reply passes the reply walk.

package sidecar

import (
	"context"
	"errors"
)

// The methods' names.
const (
	HarnessDaemonMethodContinuePlan = "harness.continue_plan"
	HarnessDaemonMethodContinue     = "harness.continue"
	HarnessDaemonMethodExport       = "harness.export"
)

// harness.continue_plan's and harness.continue's params: the network, and the spec (SessionContinueSpec).
type HarnessContinueParams struct {
	Network string `json:"network,omitempty"`
	SessionContinueSpec
}

// harness.export's params.
type HarnessExportParams struct {
	Network string `json:"network,omitempty"`
	Run     Id     `json:"run"`
}

// harness.export's reply: the lines, the session header first, and what the export left out or hashed.
type HarnessExportReply struct {
	Lines           []string `json:"lines"`
	NodeCount       int      `json:"node_count"`
	UnheldCount     int      `json:"unheld_count,omitempty"`
	PrunedPartCount int      `json:"pruned_part_count,omitempty"`
	PiiCount        int      `json:"pii_count,omitempty"`
	ReceiptsOnly    bool     `json:"receipts_only,omitempty"`
}

// The reply of an export.
func HarnessExportReplyOf(exported *SessionPiExported) *HarnessExportReply {
	reply := &HarnessExportReply{Lines: []string{}, NodeCount: exported.NodeCount, UnheldCount: exported.UnheldCount,
		PrunedPartCount: exported.PrunedPartCount, PiiCount: exported.PiiCount, ReceiptsOnly: exported.ReceiptsOnly}
	for _, line := range exported.Lines {
		reply.Lines = append(reply.Lines, string(line))
	}
	return reply
}

// The run view's methods (CTXH-M11-06): `ur harness runs` and the sdk's Runs, ExpireOldestBlobs and SetAutoExpire.
//
//	harness.runs              SessionSizesFilter: the storage view (session_storage.go), nothing of a run's text
//	harness.runs_search       SessionSearchFilter: a person's search of the verified text this device holds
//	                          (harness.runs_search_member, which names the member too, is session_search_member_daemon.go's)
//	harness.runs_expire       {cap?}: the warning's one tap, the person's confirmed act with no harness among the
//	                          caller's ancestors
//	harness.runs_auto_expire  {on}: the switch that expires again at each cap, the person's act likewise
//	harness.runs_prune_plan   SessionPruneSpec: what a prune of a run, or of entries, erases and what it cuts, listed for
//	                          the person before they confirm; nothing is erased, and nothing is listed under a harness
//	harness.runs_prune        {entries, log?}: the entries the plan listed, erased: the person's act likewise. It names no
//	                          run, since a run still open may have written more after the person read the list
const (
	HarnessDaemonMethodRuns           = "harness.runs"
	HarnessDaemonMethodRunsSearch     = "harness.runs_search"
	HarnessDaemonMethodRunsExpire     = "harness.runs_expire"
	HarnessDaemonMethodRunsAutoExpire = "harness.runs_auto_expire"
	HarnessDaemonMethodRunsPrunePlan  = "harness.runs_prune_plan"
	HarnessDaemonMethodRunsPrune      = "harness.runs_prune"
)

// harness.runs' params.
type HarnessRunsParams struct {
	Network string `json:"network,omitempty"`
	SessionSizesFilter
}

// The selected hosted network and text to search locally.
type HarnessRunsSearchParams struct {
	Network string `json:"network,omitempty"`
	SessionSearchFilter
}

// Serves the person's app query on the selected hosted network.
// underHarness checks the actual peer across the daemon's hosted networks.
func HarnessRunsSearchDaemonMethod(underHarness func(context.Context, *DaemonCall) bool) *DaemonMethod {
	return &DaemonMethod{
		Name:    HarnessDaemonMethodRunsSearch,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if !harnessPersonCall(ctx, call, underHarness) {
				return nil, ErrHarnessPersonOnly
			}
			params := &HarnessRunsSearchParams{}
			if err := harnessDaemonParams(call, params); err != nil {
				return nil, errHarnessDaemonParams
			}
			result, err := call.Sidecar.searchSessions(ctx, &params.SessionSearchFilter, &call.NetworkId)
			if err != nil {
				return nil, err
			}
			return result, nil
		},
	}
}

// Whether a call is the person's own: confirmed on a control session of a known process with no harness among its
// ancestors. An ancestry nobody checks is a harness's.
func harnessPersonCall(ctx context.Context, call *DaemonCall, underHarness func(context.Context, *DaemonCall) bool) bool {
	return call.Hello != nil && call.Hello.Mode == DaemonModeControl && 0 < call.Hello.PeerPid && call.Confirmed && call.Sidecar != nil &&
		underHarness != nil && !underHarness(ctx, call)
}

// harness.runs_expire's params: the cap warned at, network or member; empty takes the warning's.
type HarnessRunsExpireParams struct {
	Network string `json:"network,omitempty"`
	Cap     string `json:"cap,omitempty"`
}

// harness.runs_auto_expire's params.
type HarnessRunsAutoExpireParams struct {
	Network string `json:"network,omitempty"`
	On      bool   `json:"on"`
}

// harness.runs_prune_plan's and harness.runs_prune's params: the network, and the spec.
type HarnessRunsPruneParams struct {
	Network string `json:"network,omitempty"`
	SessionPruneSpec
}

// A prune asked for by its run, or by nothing: the erasure takes the entries its plan listed.
var ErrHarnessPruneUnlisted = errors.New("a prune names the entries its plan listed")

// Opens the view log of a continued agent, as harness.agent opens a new one's, so `ur harness --agent` and
// harness.events watch it.
func (self *Harness) OpenView(agentId Id) {
	self.viewLog().open(agentId, self.stamper.seqOf(agentId))
}
