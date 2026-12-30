//go:build !ios_extension && !sidecar_http

// The read side of ur harness runs (§24.10, §42.7). The CLI and this tool use SessionStorage.Sizes.
// Running an agent never hands it the person's expiry or auto-expiry controls.
package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// The command reads sizes and counts alone. No search, tree or expiry option is part of this schema.
const harnessToolRuns = "harness_runs"

// The vault is resolved first so the installed read grant can be checked before listing.
type harnessRunSizeSource interface {
	runSizeReader() (Id, func(context.Context, *SessionSizesFilter) (*SessionSizes, error), error)
}

// Capture one storage view. A later vault change is checked against the id in the result.
func (self *harnessSidecarNetwork) runSizeReader() (Id, func(context.Context, *SessionSizesFilter) (*SessionSizes, error), error) {
	store, err := self.sidecar.SessionStorage()
	if err != nil {
		return Id{}, nil, err
	}
	id, err := store.record.SessionReader().VaultId()
	if err != nil {
		return Id{}, nil, err
	}
	return id, store.Sizes, nil
}

// A network with no session store cannot advertise this command.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: harnessToolRuns, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true, New: func(harness *Harness) (HarnessTool, error) {
		if harness == nil {
			return nil, ErrHarnessToolOff
		}
		if _, ok := harness.network.(harnessRunSizeSource); !ok {
			return nil, ErrHarnessToolOff
		}
		return &harnessDesignTool{harness: harness, name: harnessToolRuns, tier: HarnessToolTierRead,
			description: "Returns run sizes and counts by agent and device, newest first or largest first by size. Includes no run text.",
			schema:      []byte(`{"type":"object","properties":{"agent":{"type":"string","minLength":1},"size":{"type":"boolean"}},"additionalProperties":false}`),
			execute:     harnessRunSizes,
		}, nil
	}})
}

// No model-supplied log or run id reaches the vault reader. Agent labels come from history and
// must be treated as untrusted data even when this device wrote the rest of the row.
func harnessRunSizes(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessToolResult, error) {
	var in struct {
		Agent string `json:"agent"`
		Size  bool   `json:"size"`
	}
	if err := harnessDesignArgs(args, &in); err != nil {
		return nil, err
	}
	source, ok := network.(harnessRunSizeSource)
	if !ok {
		return nil, errHarnessDesignUnavailable
	}
	vault, read, err := source.runSizeReader()
	if err != nil || vault == (Id{}) || read == nil {
		return nil, errHarnessDesignUnavailable
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(vault, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return nil, err
	}
	filter := &SessionSizesFilter{BySize: in.Size}
	if in.Agent != "" {
		if id, err := ParseId(in.Agent); err == nil {
			filter.AgentId = &id
		} else {
			filter.AgentLabel = in.Agent
		}
	}
	sizes, err := read(ctx, filter)
	if err != nil || sizes == nil || sizes.LogId != vault {
		return nil, errHarnessDesignUnavailable
	}
	result := newHarnessDesignResult(call)
	result.SetSource(vault.String())
	listing := &harnessRunSizesOut{Log: ToolIdText(vault), ByAgent: harnessSizeGroupsOf(sizes.ByAgent), ByDevice: harnessSizeGroupsOf(sizes.ByDevice),
		Size: sizes.NodeByteCount, BlobSize: sizes.BlobByteCount, VaultSize: sizes.VaultByteCount, Runs: []*harnessRunSizeOut{}}
	zone := harnessTimeZoneOf(network)
	for _, run := range sizes.Runs {
		row := harnessRunSizeOf(run, zone)
		if row.AgentLabel != "" {
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
			row.AgentLabel = result.Fence(row.AgentLabel)
		}
		listing.Runs = append(listing.Runs, row)
	}
	return result.toolResult(network, listing, nil)
}

// harness_runs' answer in the forms that every tool has (DESIGN-COMPUTE §31.5). The apps and the terminal read SessionSizes
// as it is.
type harnessRunSizesOut struct {
	Log  string               `json:"log"`
	Runs []*harnessRunSizeOut `json:"runs"`
	// History's totals by agent and by device, and in all; the vault's every entry.
	ByAgent   []*harnessSizeGroupOut `json:"by_agent"`
	ByDevice  []*harnessSizeGroupOut `json:"by_device"`
	Size      int64                  `json:"size"`
	BlobSize  int64                  `json:"blob_size"`
	VaultSize int64                  `json:"vault_size"`
}

// One run's history. See SessionRunSize.
type harnessRunSizeOut struct {
	Run        string `json:"run"`
	Agent      string `json:"agent,omitempty"`
	AgentLabel string `json:"agent_label,omitempty"`
	Model      string `json:"model,omitempty"`
	Device     string `json:"device"`
	Continues  string `json:"continues,omitempty"`
	HelperOf   string `json:"helper_of,omitempty"`
	FirstTime  string `json:"first_time,omitempty"`
	// Of its last entry.
	Time      string `json:"time,omitempty"`
	NodeCount int    `json:"node_count"`
	BlobCount int    `json:"blob_count"`
	// Its entries' bytes, blobs apart.
	Size           int64    `json:"size"`
	BlobSize       int64    `json:"blob_size"`
	WithheldCount  int      `json:"withheld_count,omitempty"`
	DroppedCount   int      `json:"dropped_count,omitempty"`
	ErasedCount    int      `json:"erased_count,omitempty"`
	UncheckedCount int      `json:"unchecked_count,omitempty"`
	VouchedBy      string   `json:"vouched_by,omitempty"`
	Open           bool     `json:"open,omitempty"`
	ClaimKnown     bool     `json:"claim_known,omitempty"`
	ClaimedBy      []string `json:"claimed_by,omitempty"`
}

// One session's size as a tool shows it.
func harnessRunSizeOf(run *SessionRunSize, zone *TimeZone) *harnessRunSizeOut {
	idText := func(id *Id) string {
		if id == nil {
			return ""
		}
		return ToolIdText(*id)
	}
	return &harnessRunSizeOut{
		Run: ToolIdText(run.RunId), Agent: idText(run.AgentId), AgentLabel: run.AgentLabel, Model: run.Model, Device: ToolIdText(run.WriterSidecarId),
		Continues: idText(run.ContinuesRunId), HelperOf: idText(run.HelperOfRunId), FirstTime: zone.MillisText(run.FirstMillis), Time: zone.MillisText(run.LastMillis),
		NodeCount: run.NodeCount, BlobCount: run.BlobCount, Size: run.NodeByteCount, BlobSize: run.BlobByteCount, WithheldCount: run.WithheldCount,
		DroppedCount: run.DroppedCount, ErasedCount: run.ErasedCount, UncheckedCount: run.UncheckedCount, VouchedBy: idText(run.VouchedBy), Open: run.Open,
		ClaimKnown: run.ClaimKnown, ClaimedBy: run.ClaimedBy,
	}
}

// History by one agent or one device. See SessionSizeGroup.
type harnessSizeGroupOut struct {
	Id       string `json:"id"`
	RunCount int    `json:"run_count"`
	Size     int64  `json:"size"`
	BlobSize int64  `json:"blob_size"`
}

// The sizes by repository or device as a tool shows them.
func harnessSizeGroupsOf(groups []*SessionSizeGroup) []*harnessSizeGroupOut {
	listed := []*harnessSizeGroupOut{}
	for _, group := range groups {
		listed = append(listed, &harnessSizeGroupOut{Id: ToolIdText(group.Id), RunCount: group.RunCount, Size: group.NodeByteCount, BlobSize: group.BlobByteCount})
	}
	return listed
}
