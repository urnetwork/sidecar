//go:build !ios_extension

// The upload of a held log to api (§7.9's upgrade row; D-TEAM-36; D-EVS-80): POST /network/config/adopt with the
// Signed Genesis, the entries from the retention point, each base's rows and the config pushes from version 1, every
// message verbatim. api verifies the run from its Genesis and becomes its writer; the same run again answers the same
// tip. The caller has stopped the log first (storage_log_moved.go). Nothing here signs, creates or unwraps a key.

package sidecar

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A held log's whole run, for its new holder to verify and continue.
type ConfigAdoption struct {
	SignedGenesis []byte
	// verbatim AuthEntry bytes in position order
	Entries [][]byte
	// the rows of each base among Entries
	Rows [][]byte
	// the Signed EvsPush of each config version, oldest first, from version 1
	ConfigPushes [][]byte
}

// What a whole move hands a log to: api for the hosted store.
type ConfigLogAdopter interface {
	// Adopts the run and answers its tip.
	PostConfigAdopt(ctx context.Context, adoption *ConfigAdoption) (*bridge.AuthPin, error)
	// The adopted log, which says what a lost or refused answer left there.
	ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error)
}

var _ ConfigLogAdopter = (*SidecarApi)(nil)

// POST /network/config/adopt's body (server's controller.NetworkConfigAdoptArgs reads alike).
type sidecarConfigAdoptWire struct {
	Genesis      []byte   `json:"genesis"`
	Entries      [][]byte `json:"entries"`
	Rows         [][]byte `json:"rows"`
	ConfigPushes [][]byte `json:"config_pushes,omitempty"`
}

// POST /network/config/adopt with the client's token as bearer. A refusal is a *SidecarApiError: 409 local_store for a
// network with no hosted store, 409 config_adopted where api holds another run, 403 for a run or a caller it refuses,
// 503 while the store cannot be reached.
func (self *SidecarApi) PostConfigAdopt(ctx context.Context, adoption *ConfigAdoption) (*bridge.AuthPin, error) {
	route := "POST /network/config/adopt"
	if adoption == nil || len(adoption.SignedGenesis) == 0 || len(adoption.Entries) == 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "config_adopt",
		method:    "POST",
		url:       self.settings.ApiUrl + "/network/config/adopt",
		bearer:    true,
	}, &sidecarConfigAdoptWire{
		Genesis:      adoption.SignedGenesis,
		Entries:      adoption.Entries,
		Rows:         adoption.Rows,
		ConfigPushes: adoption.ConfigPushes,
	}, reply)
	if err != nil {
		return nil, err
	}
	if reply.N == 0 || len(reply.Chain) != 32 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return &bridge.AuthPin{Version: reply.N, Chain: reply.Chain}, nil
}
