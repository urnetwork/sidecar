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
	listing := &SessionSizes{LogId: vault, ByAgent: sizes.ByAgent, ByDevice: sizes.ByDevice, NodeByteCount: sizes.NodeByteCount, BlobByteCount: sizes.BlobByteCount, VaultByteCount: sizes.VaultByteCount, Runs: []*SessionRunSize{}}
	for _, run := range sizes.Runs {
		row := *run
		if row.AgentLabel != "" {
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
			row.AgentLabel = result.Fence(row.AgentLabel)
		}
		listing.Runs = append(listing.Runs, &row)
	}
	return result.toolResult(network, listing, nil)
}
