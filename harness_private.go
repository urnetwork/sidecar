//go:build !ios_extension && !sidecar_http

// A native run keeps the private mark on every device. Ordinary agent
// repos remain ordinary, while an admitted mailbox or vault read must
// cross before any of its data can be returned to a model.
package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// Apply this after the tool's grant, path and repo guards. Never use
// the private mark as authority to enter a protected repo.
func harnessPrivateRepo(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_VAULT || kind == protocol.RepoKind_REPO_KIND_MAILBOX
}

// Inspect only actual visible hits, including grouped results. A
// malformed identity cannot establish that a hit is public.
func harnessPrivateSearch(network harnessDesignNetwork, result *SearchToolResult) (bool, error) {
	if network == nil || result == nil {
		return false, errHarnessSearchUnavailable
	}
	private := false
	inspect := func(hits []*SearchToolHit) error {
		for _, hit := range hits {
			if hit == nil {
				return errHarnessSearchUnavailable
			}
			if hit.Doc.Type == "message" {
				private = true
				continue
			}
			if hit.Doc.Type != "file" {
				continue
			}
			id, err := ParseId(hit.RepoId)
			if err != nil || id == (Id{}) {
				return errHarnessSearchUnavailable
			}
			kind := network.RepoKind(id)
			if kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED || kind == protocol.RepoKind_REPO_KIND_SECRET {
				return errHarnessSearchUnavailable
			}
			private = private || harnessPrivateRepo(kind)
		}
		return nil
	}
	if err := inspect(result.Hits); err != nil {
		return false, err
	}
	for _, group := range result.Groups {
		if group == nil {
			return false, errHarnessSearchUnavailable
		}
		if err := inspect(group.Top); err != nil {
			return false, err
		}
	}
	return private, nil
}

// Count an opaque vault part as private. Only the containing session
// node has the marks. A query returning several marked bodies uses the
// same tool invocation's one crossing, never another call's.
func harnessPrivateSession(ctx context.Context, call *HarnessCall) func(RecordKind, []byte) error {
	marked := false
	return func(kind RecordKind, body []byte) error {
		if kind == RecordKindSessionEntry {
			node := &protocol.SessionEntryBody{}
			if proto.Unmarshal(body, node) != nil {
				return errHarnessDesignNotAllowed
			}
			if node.GetMarks() & ^uint32(HarnessMarkLimitedUse) == 0 {
				return nil
			}
		} else if kind != RecordKindSessionBlob {
			return errHarnessDesignNotAllowed
		}
		if marked {
			return nil
		}
		if call == nil || call.Run() == nil {
			return errHarnessDesignNoRun
		}
		if err := call.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
			return err
		}
		marked = true
		return nil
	}
}
