// Local hook trust diagnostics only need the last observed source times, never a run's text, id or arguments.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// An aggregate read on the local control channel.
const urMethodDoctorHooks = "status.hooks"

// A run still open counts toward the daemon restart warning. Only completed coverage can establish a missing hook.
type urDoctorActivity struct {
	Open    int                         `json:"open,omitempty"`
	Sources map[string]*urDoctorSources `json:"sources,omitempty"`
	// A hosted network's runs are not known yet, so Open may be too few. Sources holds the others'.
	Unread bool `json:"unread,omitempty"`
}

// Keep timestamps separate so a hook before installation cannot hide a later MCP-only session.
type urDoctorSources struct {
	ToolMillis int64 `json:"tool_millis,omitempty"`
	HookMillis int64 `json:"hook_millis,omitempty"`
}

// Only the rows this device wrote in the personal log enter the diagnostic. A session no hook has bound is tainted from
// its first call, so its row reads untrusted, and it is the one the diagnostic looks for: of such a row it takes the
// source codes and a harness name that ur hooks, and no other word. Reading one taints the caller's runs first.
func (self *urDoctorActivity) observe(row *sidecar.RecordCoverageRow) {
	if row == nil || row.Stub || !row.Local {
		return
	}
	if !row.Ended {
		self.Open++
		return
	}
	if _, ok := mcp.HookAdapterFor(row.Harness); !ok {
		return
	}
	if self.Sources == nil {
		self.Sources = map[string]*urDoctorSources{}
	}
	current := self.Sources[row.Harness]
	if current == nil {
		current = &urDoctorSources{}
		self.Sources[row.Harness] = current
	}
	if slices.Contains(row.Sources, sidecar.RecordCoverageSourceMcp) {
		current.ToolMillis = max(current.ToolMillis, row.TimeMillis)
	}
	if slices.Contains(row.Sources, sidecar.RecordCoverageSourceHooks) {
		current.HookMillis = max(current.HookMillis, row.TimeMillis)
	}
}

// A missing observation is unknown, never evidence of a missing hook.
func (self *urDoctorActivity) untrusted(name string, installedMillis int64) bool {
	observed := self.Sources[name]
	return observed != nil && observed.ToolMillis >= installedMillis && observed.HookMillis < installedMillis
}

// Pages of runs, as *sidecar.RecordProjection gives them.
type urDoctorCoverage interface {
	Coverage(ctx context.Context, args *sidecar.RecordCoverageArgs) (*sidecar.RecordCoveragePage, error)
}

// Observes every run projection holds. A network whose config this device has not read yet, as offline since it joined,
// says only that its runs are unread: what the daemon's other networks hold is still reported.
func (self *urDoctorActivity) read(ctx context.Context, projection urDoctorCoverage, args *sidecar.RecordCoverageArgs) error {
	for ctx.Err() == nil {
		page, err := projection.Coverage(ctx, args)
		if errors.Is(err, sidecar.ErrRecordLogUnread) {
			self.Unread = true
			return nil
		}
		if err != nil {
			return err
		}
		for _, row := range page.Rows {
			self.observe(row)
		}
		if page.NextCursor == "" || page.NextCursor == args.Cursor {
			break
		}
		args.Cursor = page.NextCursor
	}
	return ctx.Err()
}

// The restart warning's words on open runs: at least so many where a network's are unread, and none where nothing is known.
func (self *urDoctorActivity) openRuns() string {
	runs := "runs"
	if self.Open == 1 {
		runs = "run"
	}
	switch {
	case !self.Unread:
		return fmt.Sprintf("%d open %s. ", self.Open, runs)
	case 0 < self.Open:
		return fmt.Sprintf("At least %d open %s. ", self.Open, runs)
	}
	return ""
}

// A daemon without hosted networks has no record to inspect.
func urDoctorHooksMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{Name: urMethodDoctorHooks, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		activity := &urDoctorActivity{}
		pid := urCallPid(call)
		for _, network := range hosting.hosted() {
			projection, err := network.Sidecar.RecordProjection()
			if err != nil {
				continue
			}
			args := &sidecar.RecordCoverageArgs{
				Logs: []string{sidecar.RecordProjectionLogVault},
				// a caller whose process cannot be read gets no untrusted row
				Untrusted: 0 < pid,
				Taint:     func() error { return network.Sidecar.TaintAncestorRuns(ctx, pid) },
			}
			if err := activity.read(ctx, projection, args); err != nil {
				return nil, err
			}
		}
		return activity, ctx.Err()
	}}}
}

// Old daemons do not answer this optional query. Missing evidence does not justify rewriting an install.
func (self *urDoctor) hooks(ctx context.Context) []urDoctorFinding {
	reply := &urDoctorActivity{}
	if self.query(ctx, urMethodDoctorHooks, reply) != nil {
		return []urDoctorFinding{urDoctorNote("No local hook activity report. Check ur status.")}
	}
	findings := []urDoctorFinding{}
	if reply.Unread {
		findings = append(findings, urDoctorNote("A network's config is not read yet, so its hook activity is not in this check. Check ur status."))
	}
	for _, name := range mcp.HarnessNamesReleased(self.cli.ingest) {
		path := filepath.Join(self.state, "harness", name+".json")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || !reply.untrusted(name, info.ModTime().UnixMilli()) {
			continue
		}
		message := "Open " + name + " and trust ur's hooks"
		if name == "codex" {
			message += " in /hooks"
		}
		findings = append(findings, urDoctorFailure(message+". Sessions have used ur tools without hook events."))
	}
	return findings
}
