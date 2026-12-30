//go:build !ios_extension

// A share's row at api and what a host makes of it (BRIDGE-M6-03; §17.9's share pins, §17.16; DESIGN-DETAILS 12.2.7;
// QD-077, QD-670; I-2).
//
// network_bridge_share holds, for each share, X's target table and Y's side, each sealed under K, with their versions
// and the accept status, and nothing else: no prefix, address or key in the clear (§2.8's api-9). The routes here are
// those that read and write it:
//
//	POST /acl/invite                          X files a code's SHA-256 and its sealed targets -> share_id
//	POST /acl/accept-invite  (look)           Y names the code's hash -> X and its sealed targets; binds nobody, takes
//	                                          no use and tells X nothing (decision 1438)
//	POST /acl/accept-invite  (claim)          Y names the code's hash and the table it was shown -> the share
//	POST /acl/accept-invite  (complete)       Y files its side and the accept status, once
//	GET  /network/bridge/share/<share_id>     both sides, to a sidecar of either network
//	DELETE /network/bridge/share/<share_id>   ends the row, by either side: X's hosts serve nothing of a share whose
//	                                          row is gone, and an open invite's code stops working
//	GET  /network/bridge/shares               the network's own shares, both sides, no table with them
//	PUT  /network/bridge/share/<share_id>/statement  what a network says of its side, signed (bridge_share_statement.go)
//
// A host of the sharing network compiles a share only from tables that hash to the pins its network's approving admin
// wrote (BridgeShareGrant; bridge_share_open.go, which every leg links). BridgeShareTableView fetches the rows off the
// compile path and keeps the newest of each, so a compile reads memory alone (BridgeCompileLocal.ShareTables). Safe for
// concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// POST /acl/invite's arguments.
type BridgeShareInviteArgs struct {
	// SHA-256 of the invite's code.
	CodeHash []byte
	// How many networks may accept it, at least 1.
	UseCount int
	// How long it stays open; 0 takes the server's 7 days.
	Window time.Duration
	// The sealed BridgeShareTargets, at version 1.
	TargetTable []byte
}

// POST /acl/invite's answer.
type BridgeShareInviteReply struct {
	ShareId    Id
	UseCount   int
	ExpireTime time.Time
}

// What a table view fetches a share's row from: SidecarApi, or the component's generation-following adapter.
type BridgeShareRowSource interface {
	GetBridgeShare(ctx context.Context, shareId Id) (*BridgeShareRow, error)
}

// The share routes a filer and a table view call: SidecarApi is one, and tests pass a fake.
type BridgeShareApi interface {
	InviteBridgeShare(ctx context.Context, args *BridgeShareInviteArgs) (*BridgeShareInviteReply, error)
	// A look at an open invite by its code's hash: nothing is claimed. A code that is unknown, spent or withdrawn is one
	// 404 like the others.
	LookBridgeShare(ctx context.Context, codeHash []byte) (*BridgeShareInviteLook, error)
	// A claim: names the code's hash and the SHA-256 of the target table the person was shown, so an invite whose table
	// is another is refused with no use taken. A claim the same network repeats answers the share it holds.
	ClaimBridgeShare(ctx context.Context, codeHash []byte, targetTableSha256 []byte) (*BridgeShareRow, error)
	// A completion: the accepting side and its status, stored once.
	CompleteBridgeShare(ctx context.Context, shareId Id, aliasTable []byte, version uint64, status BridgeShareAcceptStatus) (*BridgeShareRow, error)
	GetBridgeShare(ctx context.Context, shareId Id) (*BridgeShareRow, error)
	// Ends the share's row, from either side: an open invite, a share claimed, or one in use. A share this network has
	// none of is a 404, a *SidecarApiError.
	DeleteBridgeShare(ctx context.Context, shareId Id) error
	// This network's shares, given and taken.
	ListBridgeShares(ctx context.Context) (*BridgeShareListing, error)
	// Files what this network says of its side of the share, a Signed BridgeShareStatement by an admin's device
	// (bridge_share_statement.go), in the place of the one before.
	StateBridgeShare(ctx context.Context, shareId Id, statement []byte) error
}

// An open invite as a look answers it: the inviting network and its sealed target table.
type BridgeShareInviteLook struct {
	SharingNetworkId   Id
	SharingNetworkName string
	TargetTable        []byte
	TargetTableVersion uint64
	ExpireTime         time.Time
}

// Why a share carries nothing now though nobody ended it (GET /network/bridge/shares' paused). Wire values.
type BridgeSharePause string

const (
	BridgeSharePauseNone BridgeSharePause = ""
	// this network's plan has no sharing with other networks now
	BridgeSharePauseOwnPlan BridgeSharePause = "own_plan"
	// this network may not share outward now
	BridgeSharePauseOwnStanding BridgeSharePause = "own_standing"
	// something on the other network's side, which is not told
	BridgeSharePauseOtherNetwork BridgeSharePause = "other_network"
)

// One of a network's shares as api lists it, with no table.
type BridgeShareListed struct {
	ShareId              Id
	SharingNetworkId     Id
	SharingNetworkName   string
	AcceptingNetworkId   Id
	AcceptingNetworkName string
	AcceptStatus         BridgeShareAcceptStatus
	TargetTableVersion   uint64
	AliasTableVersion    uint64
	// The sharing side's alone, for an invite whose code still works; the zero time for none.
	InviteExpireTime time.Time
	// What the sharing network says of the share, a Signed BridgeShareStatement, nil before it said anything: to both
	// sides, unverified (bridgeShareGiven).
	GivenStatement []byte
	// The accepting side's alone: what this network said of it.
	TakenStatement []byte
	Paused         BridgeSharePause
}

// GET /network/bridge/shares' answer. Cut: more shares stand than one answer lists.
type BridgeShareListing struct {
	Shares []*BridgeShareListed
	Cut    bool
}

var _ BridgeShareApi = (*SidecarApi)(nil)

// POST /acl/invite's body.
type bridgeShareInviteWire struct {
	CodeHash           []byte `json:"code_hash"`
	UseCount           int    `json:"use_count"`
	WindowSeconds      int64  `json:"window_seconds,omitempty"`
	TargetTable        []byte `json:"target_table"`
	TargetTableVersion int64  `json:"target_table_version"`
}

// POST /acl/invite's answer.
type bridgeShareInviteReplyWire struct {
	ShareId    *Id        `json:"share_id"`
	UseCount   int        `json:"use_count"`
	ExpireTime *time.Time `json:"expire_time"`
}

// POST /acl/accept-invite's body: a look's or a claim's code hash, or a completion's share and side.
type bridgeShareAcceptWire struct {
	CodeHash          []byte `json:"code_hash,omitempty"`
	Look              bool   `json:"look,omitempty"`
	TargetTableSha256 []byte `json:"target_table_sha256,omitempty"`
	ShareId           *Id    `json:"share_id,omitempty"`
	AliasTable        []byte `json:"alias_table,omitempty"`
	AliasTableVersion int64  `json:"alias_table_version,omitempty"`
	AcceptStatus      string `json:"accept_status,omitempty"`
}

// A look's answer.
type bridgeShareLookWire struct {
	NetworkId          *Id        `json:"network_id"`
	NetworkName        string     `json:"network_name"`
	TargetTable        []byte     `json:"target_table"`
	TargetTableVersion int64      `json:"target_table_version"`
	ExpireTime         *time.Time `json:"expire_time"`
}

// GET /network/bridge/shares' answer.
type bridgeShareListWire struct {
	Shares []*bridgeShareListedWire `json:"shares"`
	Cut    bool                     `json:"cut"`
}

// One row of it.
type bridgeShareListedWire struct {
	ShareId            *Id        `json:"share_id"`
	NetworkId          *Id        `json:"network_id"`
	NetworkName        string     `json:"network_name"`
	InvitedNetworkId   *Id        `json:"invited_network_id"`
	InvitedNetworkName string     `json:"invited_network_name"`
	AcceptStatus       string     `json:"accept_status"`
	TargetTableVersion int64      `json:"target_table_version"`
	AliasTableVersion  int64      `json:"alias_table_version"`
	ExpireTime         *time.Time `json:"expire_time"`
	GivenStatement     []byte     `json:"given_statement"`
	TakenStatement     []byte     `json:"taken_statement"`
	Paused             string     `json:"paused"`
}

// The row a list carries, refusing one that names no share or no sharing network, or a status api never stores. A pause
// this build does not know is kept as it is.
func (self *bridgeShareListedWire) listed(route string) (*BridgeShareListed, error) {
	refused := fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	if self == nil || self.ShareId == nil || *self.ShareId == (Id{}) || self.NetworkId == nil || *self.NetworkId == (Id{}) ||
		self.TargetTableVersion < 1 || self.AliasTableVersion < 0 {
		return nil, refused
	}
	listed := &BridgeShareListed{
		ShareId: *self.ShareId, SharingNetworkId: *self.NetworkId, SharingNetworkName: self.NetworkName,
		AcceptingNetworkName: self.InvitedNetworkName, AcceptStatus: BridgeShareAcceptStatus(self.AcceptStatus),
		TargetTableVersion: uint64(self.TargetTableVersion), AliasTableVersion: uint64(self.AliasTableVersion),
		GivenStatement: self.GivenStatement, TakenStatement: self.TakenStatement, Paused: BridgeSharePause(self.Paused),
	}
	if self.InvitedNetworkId != nil {
		listed.AcceptingNetworkId = *self.InvitedNetworkId
	}
	if self.ExpireTime != nil {
		listed.InviteExpireTime = *self.ExpireTime
	}
	if !bridgeShareAcceptStatusKnown(listed.AcceptStatus) {
		return nil, refused
	}
	return listed, nil
}

// Whether api stores the status; "" is a share no side completed.
func bridgeShareAcceptStatusKnown(status BridgeShareAcceptStatus) bool {
	switch status {
	case "", BridgeShareAcceptStatusActive, BridgeShareAcceptStatusRefusedTooLarge, BridgeShareAcceptStatusRefusedNoSpace:
		return true
	}
	return false
}

// A share's row as GET /network/bridge/share/<share_id> and POST /acl/accept-invite answer it.
type bridgeShareRowWire struct {
	ShareId            *Id    `json:"share_id"`
	NetworkId          *Id    `json:"network_id"`
	InvitedNetworkId   *Id    `json:"invited_network_id"`
	TargetTable        []byte `json:"target_table"`
	TargetTableVersion int64  `json:"target_table_version"`
	AliasTable         []byte `json:"alias_table"`
	AliasTableVersion  int64  `json:"alias_table_version"`
	AcceptStatus       string `json:"accept_status"`
}

// The row a reply carries, refusing one that names no share, no sharing network, no target table, or a status api
// never stores.
func (self *bridgeShareRowWire) row(route string) (*BridgeShareRow, error) {
	if self.ShareId == nil || *self.ShareId == (Id{}) || self.NetworkId == nil || *self.NetworkId == (Id{}) ||
		len(self.TargetTable) == 0 || self.TargetTableVersion < 1 || self.AliasTableVersion < 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	row := &BridgeShareRow{
		ShareId: *self.ShareId, SharingNetworkId: *self.NetworkId,
		TargetTable: self.TargetTable, TargetTableVersion: uint64(self.TargetTableVersion),
		AliasTable: self.AliasTable, AliasTableVersion: uint64(self.AliasTableVersion),
		AcceptStatus: BridgeShareAcceptStatus(self.AcceptStatus),
	}
	if self.InvitedNetworkId != nil {
		row.AcceptingNetworkId = *self.InvitedNetworkId
	}
	if !bridgeShareAcceptStatusKnown(row.AcceptStatus) {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return row, nil
}

// POST /acl/invite (§8.11): files the invite's hashed code and X's sealed targets, and answers the share's id.
func (self *SidecarApi) InviteBridgeShare(ctx context.Context, args *BridgeShareInviteArgs) (*BridgeShareInviteReply, error) {
	route := "POST /acl/invite"
	if args == nil || len(args.CodeHash) != sha256.Size || args.UseCount < 1 || args.Window < 0 || len(args.TargetTable) == 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &bridgeShareInviteReplyWire{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "acl_invite", method: "POST", url: self.settings.ApiUrl + "/acl/invite", bearer: true,
	}, &bridgeShareInviteWire{
		CodeHash: args.CodeHash, UseCount: args.UseCount, WindowSeconds: int64(args.Window / time.Second),
		TargetTable: args.TargetTable, TargetTableVersion: 1,
	}, reply)
	if err != nil {
		return nil, err
	}
	if reply.ShareId == nil || *reply.ShareId == (Id{}) || reply.ExpireTime == nil {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return &BridgeShareInviteReply{ShareId: *reply.ShareId, UseCount: reply.UseCount, ExpireTime: *reply.ExpireTime}, nil
}

// POST /acl/accept-invite, a look (decision 1438): the invite as it stands, with nothing claimed.
func (self *SidecarApi) LookBridgeShare(ctx context.Context, codeHash []byte) (*BridgeShareInviteLook, error) {
	route := "POST /acl/accept-invite"
	if len(codeHash) != sha256.Size {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &bridgeShareLookWire{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "acl_accept_invite_look", method: "POST", url: self.settings.ApiUrl + "/acl/accept-invite", bearer: true,
	}, &bridgeShareAcceptWire{CodeHash: codeHash, Look: true}, reply)
	if err != nil {
		return nil, err
	}
	if reply.NetworkId == nil || *reply.NetworkId == (Id{}) || len(reply.TargetTable) == 0 || reply.TargetTableVersion < 1 || reply.ExpireTime == nil {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return &BridgeShareInviteLook{
		SharingNetworkId: *reply.NetworkId, SharingNetworkName: reply.NetworkName,
		TargetTable: reply.TargetTable, TargetTableVersion: uint64(reply.TargetTableVersion), ExpireTime: *reply.ExpireTime,
	}, nil
}

// POST /acl/accept-invite, a claim (§8.11): binds this network to a share of the code and answers it.
func (self *SidecarApi) ClaimBridgeShare(ctx context.Context, codeHash []byte, targetTableSha256 []byte) (*BridgeShareRow, error) {
	route := "POST /acl/accept-invite"
	if len(codeHash) != sha256.Size || len(targetTableSha256) != sha256.Size {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	return self.acceptBridgeShare(ctx, route, "acl_accept_invite_claim", &bridgeShareAcceptWire{CodeHash: codeHash, TargetTableSha256: targetTableSha256})
}

// POST /acl/accept-invite, a completion (§8.11): files this network's side of a share it claimed, once.
func (self *SidecarApi) CompleteBridgeShare(ctx context.Context, shareId Id, aliasTable []byte, version uint64, status BridgeShareAcceptStatus) (*BridgeShareRow, error) {
	route := "POST /acl/accept-invite"
	if shareId == (Id{}) || len(aliasTable) == 0 || version < 1 || status == "" {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	return self.acceptBridgeShare(ctx, route, "acl_accept_invite_complete", &bridgeShareAcceptWire{
		ShareId: &shareId, AliasTable: aliasTable, AliasTableVersion: int64(version), AcceptStatus: string(status),
	})
}

// POST /acl/accept-invite with wire, a claim or a completion, answered with the share's row.
func (self *SidecarApi) acceptBridgeShare(ctx context.Context, route string, operation string, wire *bridgeShareAcceptWire) (*BridgeShareRow, error) {
	reply := &bridgeShareRowWire{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: operation, method: "POST", url: self.settings.ApiUrl + "/acl/accept-invite", bearer: true,
	}, wire, reply)
	if err != nil {
		return nil, err
	}
	return reply.row(route)
}

// GET /network/bridge/share/<share_id> (§17.16): both sides of a share, to a sidecar of either network.
func (self *SidecarApi) GetBridgeShare(ctx context.Context, shareId Id) (*BridgeShareRow, error) {
	route := "GET /network/bridge/share/<share_id>"
	if shareId == (Id{}) {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &bridgeShareRowWire{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "bridge_share", method: "GET", url: self.settings.ApiUrl + "/network/bridge/share/" + shareId.String(), bearer: true,
	}, nil, reply)
	if err != nil {
		return nil, err
	}
	row, err := reply.row(route)
	if err != nil {
		return nil, err
	}
	// an answer about another share than the one asked for is not this route's
	if row.ShareId != shareId {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return row, nil
}

// DELETE /network/bridge/share/<share_id> (decision 1438): ends the share's row, from either side.
func (self *SidecarApi) DeleteBridgeShare(ctx context.Context, shareId Id) error {
	route := "DELETE /network/bridge/share/<share_id>"
	if shareId == (Id{}) {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &struct {
		ShareId *Id `json:"share_id"`
	}{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "bridge_share_delete", method: "DELETE", url: self.settings.ApiUrl + "/network/bridge/share/" + shareId.String(), bearer: true,
	}, nil, reply)
	if err != nil {
		return err
	}
	if reply.ShareId == nil || *reply.ShareId != shareId {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return nil
}

// PUT /network/bridge/share/<share_id>/statement (decision 1593): what this network says of its side of the share.
func (self *SidecarApi) StateBridgeShare(ctx context.Context, shareId Id, statement []byte) error {
	route := "PUT /network/bridge/share/<share_id>/statement"
	if shareId == (Id{}) || len(statement) == 0 {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	return self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "bridge_share_state", method: "PUT", url: self.settings.ApiUrl + "/network/bridge/share/" + shareId.String() + "/statement", bearer: true,
	}, &bridgeShareStatementWire{Statement: statement}, nil)
}

// PUT /network/bridge/share/<share_id>/statement's body.
type bridgeShareStatementWire struct {
	Statement []byte `json:"statement"`
}

// GET /network/bridge/shares (decision 1438): this network's shares, both sides, with no table.
func (self *SidecarApi) ListBridgeShares(ctx context.Context) (*BridgeShareListing, error) {
	return self.listBridgeShares(ctx, "")
}

// ListBridgeShares without what the networks signed of each share: all a host asks each minute (bridge_share_watch.go).
func (self *SidecarApi) ListBridgeSharesStanding(ctx context.Context) (*BridgeShareListing, error) {
	return self.listBridgeShares(ctx, "?statements=false")
}

// One page of the server's share rows for this network, and whether more were left out.
func (self *SidecarApi) listBridgeShares(ctx context.Context, query string) (*BridgeShareListing, error) {
	route := "GET /network/bridge/shares"
	reply := &bridgeShareListWire{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: route, operation: "bridge_shares", method: "GET", url: self.settings.ApiUrl + "/network/bridge/shares" + query, bearer: true,
	}, nil, reply)
	if err != nil {
		return nil, err
	}
	listing := &BridgeShareListing{Shares: make([]*BridgeShareListed, 0, len(reply.Shares)), Cut: reply.Cut}
	for _, wire := range reply.Shares {
		listed, err := wire.listed(route)
		if err != nil {
			return nil, err
		}
		listing.Shares = append(listing.Shares, listed)
	}
	return listing, nil
}

// Tunables of a table view.
type BridgeShareTableViewSettings struct {
	// How long one share's fetch may take: 30 s. Non-positive is the default.
	FetchTimeout time.Duration
	// The most shares a view keeps rows for, the oldest fetched dropped first: 1,024. Non-positive is the default.
	ShareMaxCount int
}

// The values above.
func DefaultBridgeShareTableViewSettings() *BridgeShareTableViewSettings {
	return &BridgeShareTableViewSettings{
		FetchTimeout:  30 * time.Second,
		ShareMaxCount: 1024,
	}
}

// The shares' rows a host's compile reads, fetched off the compile path (the file's comment; DESIGN-DETAILS 12.2.7's
// local.ShareTables): a component refreshes it each ShareTableRefreshInterval and when a head names a share it holds no
// row for. Nothing here is trusted: the compile holds every row to its grant file's pins.
type BridgeShareTableView struct {
	api      BridgeShareRowSource
	settings *BridgeShareTableViewSettings

	stateLock sync.Mutex
	rows      map[Id]*BridgeShareRow
	// fetch order, oldest first
	order []Id
}

// A view fetching through api; settings nil is the defaults.
func NewBridgeShareTableView(api BridgeShareRowSource, settings *BridgeShareTableViewSettings) (*BridgeShareTableView, error) {
	if api == nil {
		return nil, fmt.Errorf("%w: a table view needs the share routes", errInvalidSettings)
	}
	defaults := DefaultBridgeShareTableViewSettings()
	read := *defaults
	if settings != nil {
		if 0 < settings.FetchTimeout {
			read.FetchTimeout = settings.FetchTimeout
		}
		if 0 < settings.ShareMaxCount {
			read.ShareMaxCount = settings.ShareMaxCount
		}
	}
	return &BridgeShareTableView{api: api, settings: &read, rows: map[Id]*BridgeShareRow{}}, nil
}

// Fetches each share's row again and keeps it. A share api no longer holds, a 404, is dropped: it was revoked. Any
// other failure keeps the row held and is answered once every share was tried.
func (self *BridgeShareTableView) Refresh(ctx context.Context, shareIds []Id) error {
	var failed error
	for _, shareId := range shareIds {
		fetchCtx, cancel := context.WithTimeout(ctx, self.settings.FetchTimeout)
		row, err := self.api.GetBridgeShare(fetchCtx, shareId)
		cancel()
		var apiErr *SidecarApiError
		switch {
		case err == nil:
			self.keep(row)
		case errors.As(err, &apiErr) && apiErr.Status == 404:
			self.drop(shareId)
		default:
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// Keeps row as the share's newest.
func (self *BridgeShareTableView) keep(row *BridgeShareRow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, held := self.rows[row.ShareId]; held {
		self.order = slices.DeleteFunc(self.order, func(shareId Id) bool { return shareId == row.ShareId })
	}
	self.rows[row.ShareId] = row
	self.order = append(self.order, row.ShareId)
	for self.settings.ShareMaxCount < len(self.order) {
		delete(self.rows, self.order[0])
		self.order = self.order[1:]
	}
}

// Forgets the share's row.
func (self *BridgeShareTableView) drop(shareId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.rows, shareId)
	self.order = slices.DeleteFunc(self.order, func(held Id) bool { return held == shareId })
}

// The row held for a share, nil for none. The caller must not change it.
func (self *BridgeShareTableView) Row(shareId Id) *BridgeShareRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.rows[shareId]
}

// Every row held, in share id order: what a compile takes as its ShareTables.
func (self *BridgeShareTableView) Rows() []*BridgeShareRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows := make([]*BridgeShareRow, 0, len(self.rows))
	for _, row := range self.rows {
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a *BridgeShareRow, b *BridgeShareRow) int { return a.ShareId.Cmp(b.ShareId) })
	return rows
}
