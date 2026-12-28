//go:build !sidecar_http && !sidecar_page && !ios_extension

// The routes of the shares between two networks' bridges on the fake api (§8.11, §17.9; owner decisions 1438, 1593), as far
// as the network that takes a share uses them:
//
//	POST /acl/accept-invite                         a look answers an open invite by its code's hash, a claim binds the
//	                                                caller's network to it for the table it was shown, and a completion
//	                                                files that network's side once
//	GET /network/bridge/share/<share_id>            both sides' sealed tables
//	GET /network/bridge/shares                      the caller's network's shares, with what each network signed of them
//	PUT /network/bridge/share/<share_id>/statement  what the caller's network says of its side
//
// The caller is the bearer's client, and a share is there for its two networks alone: 404 to any other. The network that
// gives the share is played by the test, which makes its invite and files its statement by hand (AddInvite, State). What
// it would call itself, and either side's end, answers the mux's 404.
//
// The routes are served once a test calls ServeBridgeShares; until then the mux answers 404.

package sidecartest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The routes' limits.
type FakeApiBridgeSharesSettings struct {
	// How long an invite stays open: 24 h.
	InviteTimeout time.Duration
}

func DefaultFakeApiBridgeSharesSettings() *FakeApiBridgeSharesSettings {
	return &FakeApiBridgeSharesSettings{InviteTimeout: 24 * time.Hour}
}

// The share routes as ServeBridgeShares serves them. Safe for concurrent use.
type FakeApiBridgeShares struct {
	api      *FakeApi
	settings *FakeApiBridgeSharesSettings

	stateLock sync.Mutex
	// in the order they were made
	shares []*fakeApiBridgeShare
}

// One share: its row, the invite it began as, and each network's newest statement.
type fakeApiBridgeShare struct {
	row         *sidecar.BridgeShareRow
	networkName string
	codeSha256  []byte
	expireTime  time.Time
	given       []byte
	taken       []byte
}

// A share's row as GET /network/bridge/share/<share_id> and POST /acl/accept-invite answer it.
type fakeApiBridgeShareRow struct {
	ShareId            sidecar.Id  `json:"share_id"`
	NetworkId          sidecar.Id  `json:"network_id"`
	InvitedNetworkId   *sidecar.Id `json:"invited_network_id,omitempty"`
	TargetTable        []byte      `json:"target_table"`
	TargetTableVersion uint64      `json:"target_table_version"`
	AliasTable         []byte      `json:"alias_table,omitempty"`
	AliasTableVersion  uint64      `json:"alias_table_version"`
	AcceptStatus       string      `json:"accept_status"`
}

// A share as GET /network/bridge/shares lists it.
type fakeApiBridgeShareListed struct {
	ShareId            sidecar.Id  `json:"share_id"`
	NetworkId          sidecar.Id  `json:"network_id"`
	NetworkName        string      `json:"network_name"`
	InvitedNetworkId   *sidecar.Id `json:"invited_network_id,omitempty"`
	AcceptStatus       string      `json:"accept_status"`
	TargetTableVersion uint64      `json:"target_table_version"`
	AliasTableVersion  uint64      `json:"alias_table_version"`
	ExpireTime         *time.Time  `json:"expire_time,omitempty"`
	GivenStatement     []byte      `json:"given_statement,omitempty"`
	TakenStatement     []byte      `json:"taken_statement,omitempty"`
}

// Serves the share routes from now on, with no share yet; settings nil takes the defaults. An api serves them once.
func (self *FakeApi) ServeBridgeShares(settings *FakeApiBridgeSharesSettings) *FakeApiBridgeShares {
	if settings == nil {
		settings = DefaultFakeApiBridgeSharesSettings()
	}
	shares := &FakeApiBridgeShares{api: self, settings: settings}
	for route, serve := range map[string]func(http.ResponseWriter, *http.Request, sidecar.Id){
		"POST /acl/accept-invite":                       shares.accept,
		"GET /network/bridge/share/{shareId}":           shares.get,
		"GET /network/bridge/shares":                    shares.list,
		"PUT /network/bridge/share/{shareId}/statement": shares.state,
	} {
		self.mux.HandleFunc(route, self.counted(route, func(writer http.ResponseWriter, request *http.Request) {
			if client, _ := self.requireClient(writer, request); client != nil {
				serve(writer, request, client.networkId)
			}
		}))
	}
	return shares
}

// An invite of networkId's under its code's SHA-256, with its sealed target table: the share's id.
func (self *FakeApiBridgeShares) AddInvite(networkId sidecar.Id, networkName string, codeSha256 []byte, targetTable []byte) sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shareId := sidecar.NewId()
	self.shares = append(self.shares, &fakeApiBridgeShare{
		row:         &sidecar.BridgeShareRow{ShareId: shareId, SharingNetworkId: networkId, TargetTable: bytes.Clone(targetTable), TargetTableVersion: 1},
		networkName: networkName, codeSha256: bytes.Clone(codeSha256), expireTime: self.api.clock.Now().Add(self.settings.InviteTimeout),
	})
	return shareId
}

// The share's row as it stands, nil for none.
func (self *FakeApiBridgeShares) Row(shareId sidecar.Id) *sidecar.BridgeShareRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	share := self.findWithLock(shareId)
	if share == nil {
		return nil
	}
	copied := *share.row
	return &copied
}

// What the sharing network says of the share, a Signed BridgeShareStatement, in the place of the one before. False for no
// such share.
func (self *FakeApiBridgeShares) State(shareId sidecar.Id, statement []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	share := self.findWithLock(shareId)
	if share == nil {
		return false
	}
	share.given = bytes.Clone(statement)
	return true
}

func (self *FakeApiBridgeShares) findWithLock(shareId sidecar.Id) *fakeApiBridgeShare {
	for _, share := range self.shares {
		if share.row.ShareId == shareId {
			return share
		}
	}
	return nil
}

// The share of the request's path, nil where networkId is neither of its networks.
func (self *FakeApiBridgeShares) ofPathWithLock(request *http.Request, networkId sidecar.Id) *fakeApiBridgeShare {
	shareId, err := sidecar.ParseId(request.PathValue("shareId"))
	if err != nil {
		return nil
	}
	share := self.findWithLock(shareId)
	if share == nil || share.row.SharingNetworkId != networkId && share.row.AcceptingNetworkId != networkId {
		return nil
	}
	return share
}

func (self *fakeApiBridgeShare) wire() *fakeApiBridgeShareRow {
	row := self.row
	wire := &fakeApiBridgeShareRow{
		ShareId: row.ShareId, NetworkId: row.SharingNetworkId, TargetTable: row.TargetTable, TargetTableVersion: row.TargetTableVersion,
		AliasTable: row.AliasTable, AliasTableVersion: row.AliasTableVersion, AcceptStatus: string(row.AcceptStatus),
	}
	if row.AcceptingNetworkId != (sidecar.Id{}) {
		invitedNetworkId := row.AcceptingNetworkId
		wire.InvitedNetworkId = &invitedNetworkId
	}
	return wire
}

// The body as JSON into value, false after answering 400.
func (self *FakeApiBridgeShares) read(writer http.ResponseWriter, request *http.Request, value any) bool {
	body, err := io.ReadAll(io.LimitReader(request.Body, self.api.settings.MaxRequestByteCount+1))
	if err != nil || self.api.settings.MaxRequestByteCount < int64(len(body)) || json.Unmarshal(body, value) != nil {
		fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", "The body is not this route's.", nil)
		return false
	}
	return true
}

func fakeApiNoBridgeShare(writer http.ResponseWriter) {
	fakeApiRefuse(writer, http.StatusNotFound, "not_found", "There is no such share.", nil)
}

// POST /acl/accept-invite: the file header's look, claim and completion.
func (self *FakeApiBridgeShares) accept(writer http.ResponseWriter, request *http.Request, networkId sidecar.Id) {
	args := &struct {
		CodeSha256        []byte      `json:"code_hash"`
		Look              bool        `json:"look"`
		TargetTableSha256 []byte      `json:"target_table_sha256"`
		ShareId           *sidecar.Id `json:"share_id"`
		AliasTable        []byte      `json:"alias_table"`
		AliasTableVersion uint64      `json:"alias_table_version"`
		AcceptStatus      string      `json:"accept_status"`
	}{}
	if !self.read(writer, request, args) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if args.ShareId != nil {
		share := self.findWithLock(*args.ShareId)
		switch {
		case share == nil || share.row.AcceptingNetworkId != networkId:
			fakeApiNoBridgeShare(writer)
		case share.row.AcceptStatus != "" && (string(share.row.AcceptStatus) != args.AcceptStatus || !bytes.Equal(share.row.AliasTable, args.AliasTable)):
			fakeApiRefuse(writer, http.StatusConflict, "conflict", "The share is completed.", nil)
		default:
			share.row.AliasTable, share.row.AliasTableVersion = args.AliasTable, args.AliasTableVersion
			share.row.AcceptStatus = sidecar.BridgeShareAcceptStatus(args.AcceptStatus)
			fakeApiWriteJson(writer, http.StatusOK, share.wire())
		}
		return
	}
	index := slices.IndexFunc(self.shares, func(share *fakeApiBridgeShare) bool { return bytes.Equal(share.codeSha256, args.CodeSha256) })
	if index < 0 {
		fakeApiNoBridgeShare(writer)
		return
	}
	share := self.shares[index]
	claimed := share.row.AcceptingNetworkId != (sidecar.Id{})
	switch {
	case claimed && (args.Look || share.row.AcceptingNetworkId != networkId), !claimed && !self.api.clock.Now().Before(share.expireTime):
		fakeApiNoBridgeShare(writer)
	case args.Look:
		fakeApiWriteJson(writer, http.StatusOK, &struct {
			NetworkId          sidecar.Id `json:"network_id"`
			NetworkName        string     `json:"network_name"`
			TargetTable        []byte     `json:"target_table"`
			TargetTableVersion uint64     `json:"target_table_version"`
			ExpireTime         time.Time  `json:"expire_time"`
		}{
			NetworkId: share.row.SharingNetworkId, NetworkName: share.networkName, TargetTable: share.row.TargetTable,
			TargetTableVersion: share.row.TargetTableVersion, ExpireTime: share.expireTime,
		})
	case !bytes.Equal(args.TargetTableSha256, sidecar.BridgeShareTableSha256(share.row.TargetTable)):
		fakeApiRefuse(writer, http.StatusConflict, "conflict", "The invite is not the one shown.", nil)
	default:
		share.row.AcceptingNetworkId = networkId
		fakeApiWriteJson(writer, http.StatusOK, share.wire())
	}
}

func (self *FakeApiBridgeShares) get(writer http.ResponseWriter, request *http.Request, networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	share := self.ofPathWithLock(request, networkId)
	if share == nil {
		fakeApiNoBridgeShare(writer)
		return
	}
	fakeApiWriteJson(writer, http.StatusOK, share.wire())
}

func (self *FakeApiBridgeShares) list(writer http.ResponseWriter, request *http.Request, networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	listed := []*fakeApiBridgeShareListed{}
	for _, share := range self.shares {
		row := share.wire()
		if row.NetworkId != networkId && (row.InvitedNetworkId == nil || *row.InvitedNetworkId != networkId) {
			continue
		}
		answer := &fakeApiBridgeShareListed{
			ShareId: row.ShareId, NetworkId: row.NetworkId, NetworkName: share.networkName, InvitedNetworkId: row.InvitedNetworkId,
			AcceptStatus: row.AcceptStatus, TargetTableVersion: row.TargetTableVersion, AliasTableVersion: row.AliasTableVersion,
		}
		if row.InvitedNetworkId == nil {
			expireTime := share.expireTime
			answer.ExpireTime = &expireTime
		}
		if request.URL.Query().Get("statements") != "false" {
			answer.GivenStatement, answer.TakenStatement = share.given, share.taken
		}
		listed = append(listed, answer)
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{"shares": listed, "cut": false})
}

func (self *FakeApiBridgeShares) state(writer http.ResponseWriter, request *http.Request, networkId sidecar.Id) {
	args := &struct {
		Statement []byte `json:"statement"`
	}{}
	if !self.read(writer, request, args) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	share := self.ofPathWithLock(request, networkId)
	switch {
	case share == nil:
		fakeApiNoBridgeShare(writer)
		return
	case share.row.SharingNetworkId == networkId:
		share.given = args.Statement
	default:
		share.taken = args.Statement
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{})
}
