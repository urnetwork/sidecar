// A VPN component following its Community store (STORAGE-814 T62; D-SDK-35; §18.6's community row; owner decision 816's
// answer 15; FS-146; question storage-plan-vpn-community-handoff, QD-1579): a Community network's log, config and gkm
// live only in its local store, which api neither holds nor projects, and which a VPN component can reach neither by
// sockets nor by the sidecar subprotocol within its budget. So its sidecar role, whenever it runs, hands the
// component pages read from its store (bridge_setup_community.go, the device RPC's ForwardingCommunity), and the
// component's Forwarder reads them through the readers here exactly as it reads api's and gkm's answers, trusting the
// role with nothing it does not verify:
//
//	tier      api's answer to F's projection read decides it: its 409 local_store marker turns the feed on, kept in
//	          the store so an api out of reach changes nothing, and a projection api serves turns it off and drops what
//	          was fed. Off, every reader is api's or gkm's own and the compile takes no paired device: Pro and Team
//	          unchanged, byte for byte, whatever a role hands, and once api has served the log a page is refused
//	log       a page's genesis, entries and rows, held at intake as the follow holds api's: the genesis to the
//	          anchor, the entries this network's, consecutive and chained, the first onto the Forwarder's tip, the
//	          feed's newest entry or the anchored genesis, or a base (a retention point); each base with its rows,
//	          held to its rows_sha256, and no other rows. They wait under community-log/ and community-rows/ until
//	          the Forwarder's follow reads them as api's pages (ReadConfigProjection), which checks them again and
//	          whose judge verifies every signature: a forged entry fails there as one api served would
//	gkm       the config repo's Signed GenRotates, GroupForms and the DelegationWraps to its forwarding Delegations,
//	          verbatim, answered to the Forwarder's three gkm reads (Generations, Wraps, Forms), which verify each as
//	          gkm's answers are verified (§10.9's checks at the judged state): one that does not opens nothing
//	heads     a base's head as evs answered the role's read of it: each exchange of a fresh forwarding head reader
//	          (NewForwardingConfigHeads) at an anchor, its request's key and its answer's bytes, in frames
//	          (ForwarderCommunityHeadFrame) and a last frame that counts them. The Forwarder's head read runs that same
//	          reader, fresh, over a transport that answers each request from the frames (forwarderCommunityReplay): one
//	          evs code path, so the chain from C_0 to the C_v the base names, each push's signature under the
//	          anchor's keys and every record and segment are checked here as they are against evs, and a request the
//	          frames do not answer withholds the head
//	paired    each paired device's reach answer as the role's pairing route verified it (ForwarderCommunityPairedFrame),
//	          into the compile on Community alone (BridgeCompileLocal.Community, PairedPeers), which holds each to the
//	          rows and the block (bridge_community_paired.go); an answer carries no signature, so the component trusts
//	          it as far as the role's own compile does and no further
//	between   between the role's runs the Forwarder keeps its last verified state: a narrowing signed on another
//	          device applies at the role's next run, which owner decision 816 accepts for Community, while a revocation
//	          cuts off at once through api's removal of the revoked device's clients (§7.10; identity_remove_api.go)
//
// Every record is under the Forwarder's sealed store, named with at most two segments of lowercase letters, digits and
// dashes, as the VPN component's store takes them. A page is held whole while it is checked, bounded by
// ForwardingCommunityPageByteCount; a head's answers go to the store a frame at a time and are read back a record at a
// time, so no answer is held whole (§11.15's working set). Every limit is a settings field (QD-702).
//
// On every leg, the ios_extension legs' included, with no connect import: an app's VPN component links it. Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A page the component does not take: past its bounds, off the anchored chain, or of a kind it does not know. Nothing
// of a refused page is kept.
var ErrForwarderCommunityRefused = errors.New("forwarder community: a page refused")

// The role handed no answer for a request a head read made: the head waits for its next run.
var errForwarderCommunityNotHanded = errors.New("forwarder community: no answer was handed for this read")

// api's code for a network whose log is in a local store, the 409 on its projection route.
const forwarderCommunityLocalStoreCode = "local_store"

// The feed's record names in the forwarding store (the file's comment).
const (
	forwarderCommunityModeName   = "community-mode"
	forwarderCommunityRangeName  = "community-range"
	forwarderCommunityGenesis    = "community-genesis"
	forwarderCommunityBaseName   = "community-base"
	forwarderCommunityLogPrefix  = "community-log/"
	forwarderCommunityRowsPrefix = "community-rows/"
	forwarderCommunityGkmPrefix  = "community-gkm/"
	forwarderCommunityFormsName  = forwarderCommunityGkmPrefix + "forms"
	forwarderCommunityPairedName = "community-paired"
	// a head's answer bytes, each exchange's state, and each whole recording
	forwarderCommunityPartPrefix      = "community-hx/"
	forwarderCommunityExchangePrefix  = "community-hk/"
	forwarderCommunityRecordingPrefix = "community-hm/"
	// what the replaying head reader keeps, its pins, reads and file versions, apart from api's reader's evs- names
	forwarderCommunityReplayPrefix = "community-"
)

// The mode records' values.
const (
	forwarderCommunityModeOn     = "community"
	forwarderCommunityModeHosted = "hosted"
)

// The prefix of a wrap query's recipient that names a Delegation (forwarderWrapRecipient).
const forwarderCommunityDelegationRecipient = "d:"

// The url the replaying head reader reads at, which no request leaves for (forwarderCommunityReplay).
const forwarderCommunityReplayUrl = "https://community.forwarding.invalid"

// The label the exchange keys are hashed under.
const forwarderCommunityExchangeLabel = "UR forwarding community exchange 1"

// Tunables of the feed.
type ForwarderCommunitySettings struct {
	// The most bytes one page carries, all its fields together, which the role sizes its pages to: 1 MiB.
	ForwardingCommunityPageByteCount int64
	// The most entries one projection answer carries, within the page's bytes: 1024.
	ProjectionEntryMaxCount int
	// The most entries the feed holds that the Forwarder has not followed: 65,536.
	PendingEntryMaxCount int
	// The most bytes one base's head's answers take, and how many exchanges they may be: 64 MiB and 4,096.
	HeadMaxByteCount     int64
	HeadExchangeMaxCount int
	// How many bases' answers are kept: 2, as the Forwarder keeps two heads.
	HeadKeepCount int
	// The most bytes of a request the replay reads to find its answer: 64 KiB, past any read evs takes.
	RequestMaxByteCount int64
	// The most gkm statements the feed holds, and their bytes: 4,096 and 4 MiB.
	GkmMaxCount     int
	GkmMaxByteCount int64
	// The most paired devices, and the most routes one answer may name: 64 and 256.
	PairedMaxCount      int
	PairedRouteMaxCount int
}

// The defaults, a fresh value each call.
func DefaultForwarderCommunitySettings() *ForwarderCommunitySettings {
	return &ForwarderCommunitySettings{
		ForwardingCommunityPageByteCount: 1024 * 1024,
		ProjectionEntryMaxCount:          1024,
		PendingEntryMaxCount:             65536,
		HeadMaxByteCount:                 64 * 1024 * 1024,
		HeadExchangeMaxCount:             4096,
		HeadKeepCount:                    2,
		RequestMaxByteCount:              64 * 1024,
		GkmMaxCount:                      4096,
		GkmMaxByteCount:                  4 * 1024 * 1024,
		PairedMaxCount:                   64,
		PairedRouteMaxCount:              256,
	}
}

// Refuses settings the feed cannot run by.
func (self *ForwarderCommunitySettings) Validate() error {
	switch {
	case self.ForwardingCommunityPageByteCount < 4096 || self.ProjectionEntryMaxCount <= 0 || self.PendingEntryMaxCount <= 0:
		return fmt.Errorf("%w: a forwarder community's page bounds", errInvalidSettings)
	case self.HeadMaxByteCount <= 0 || self.HeadExchangeMaxCount <= 0 || self.HeadKeepCount <= 0 || self.RequestMaxByteCount <= 0:
		return fmt.Errorf("%w: a forwarder community's head bounds", errInvalidSettings)
	case self.GkmMaxCount <= 0 || self.GkmMaxByteCount <= 0 || self.PairedMaxCount <= 0 || self.PairedRouteMaxCount < 0:
		return fmt.Errorf("%w: a forwarder community's gkm or paired bounds", errInvalidSettings)
	}
	return nil
}

// One page a sidecar role hands its VPN component (the device RPC's ForwardingCommunity), each field proto bytes.
type ForwarderCommunityPage struct {
	// The Signed Genesis, verbatim, which must hash to the anchor's genesis_sha256.
	SignedGenesis []byte
	// AuthEntries at consecutive positions, verbatim, as a projection serves them.
	Entries [][]byte
	// Each base's ProjectionRows among Entries, verbatim.
	Rows [][]byte
	// A base's head as evs answered the role's read of it (ForwarderCommunityHeadFrame).
	Heads [][]byte
	// The config repo's Signed GenRotates, GroupForms and DelegationWraps, verbatim. A page carrying any GroupForm
	// carries them all, in gkm's order.
	Gkm [][]byte
	// The paired devices' reach answers (ForwarderCommunityPairedFrame), the whole set; one frame naming no device for
	// none; no frame for no change.
	Paired [][]byte
}

// What the page carries, in bytes.
func (self *ForwarderCommunityPage) ByteCount() int64 {
	count := int64(len(self.SignedGenesis))
	for _, field := range [][][]byte{self.Entries, self.Rows, self.Heads, self.Gkm, self.Paired} {
		for _, item := range field {
			count += int64(len(item))
		}
	}
	return count
}

// Whether the page carries nothing: an ask of where the component stands.
func (self *ForwarderCommunityPage) Empty() bool {
	return len(self.SignedGenesis) == 0 && len(self.Entries) == 0 && len(self.Rows) == 0 && len(self.Heads) == 0 &&
		len(self.Gkm) == 0 && len(self.Paired) == 0
}

// A base, by the config version and chain value C_v it names: which head a recording is of.
type ForwarderCommunityBase struct {
	Version uint64
	Chain   [sha256.Size]byte
}

// The base as 40 bytes: the version, big-endian, then the chain.
func (self ForwarderCommunityBase) Bytes() []byte {
	data := binary.BigEndian.AppendUint64(make([]byte, 0, 8+sha256.Size), self.Version)
	return append(data, self.Chain[:]...)
}

// A base from its 40 bytes.
func ParseForwarderCommunityBase(data []byte) (ForwarderCommunityBase, error) {
	if len(data) != 8+sha256.Size {
		return ForwarderCommunityBase{}, fmt.Errorf("%w: a base of %d bytes", ErrForwarderCommunityRefused, len(data))
	}
	return ForwarderCommunityBase{Version: binary.BigEndian.Uint64(data[:8]), Chain: [sha256.Size]byte(data[8:])}, nil
}

// Where a component stands, which it answers each page with.
type ForwarderCommunityStanding struct {
	// api answered F's projection with its local_store marker: the feed is on.
	Community bool
	// api served F's projection: the network's log is api's, and the component takes no page.
	Hosted bool
	// The Forwarder's newest stored entry, nil before one: the role hands entries after it.
	Tip *bridge.AuthPin
	// The bases whose head the component holds, its Forwarder's or a whole recording.
	Heads []ForwarderCommunityBase
	// The newest base the component took whose head it does not hold, nil for none: the head the role reads and hands.
	Wanted *ForwarderCommunityBase
	// The newest generation of the config repo whose key the component holds in the run from the first, 0 for none:
	// the role hands the gkm statements past it.
	NewestGeneration uint64
	// The most bytes the component takes in one page.
	PageByteCount int64
}

// Whether the component holds base's head.
func (self *ForwarderCommunityStanding) HoldsHead(base ForwarderCommunityBase) bool {
	return self != nil && slices.Contains(self.Heads, base)
}

// One frame of a base's head (the file's heads row), as proto bytes:
//
//	1 version    uint64   the base's config version
//	2 chain      bytes    the base's C_v, 32 bytes
//	3 key        bytes    the exchange's key (ForwarderCommunityExchangeKey), 32 bytes; absent in the last frame
//	4 offset     uint64   where data starts in the answer
//	5 data       bytes    the answer's bytes from offset
//	6 total      uint64   the answer's whole size
//	7 exchanges  uint64   in the last frame alone: how many exchanges the recording holds
type ForwarderCommunityHeadFrame struct {
	Base          ForwarderCommunityBase
	Key           [sha256.Size]byte
	Offset        int64
	Data          []byte
	Total         int64
	ExchangeCount int
}

// The frame as proto bytes.
func (self *ForwarderCommunityHeadFrame) Marshal() []byte {
	data := make([]byte, 0, 96+len(self.Data))
	data = protowire.AppendTag(data, 1, protowire.VarintType)
	data = protowire.AppendVarint(data, self.Base.Version)
	data = protowire.AppendTag(data, 2, protowire.BytesType)
	data = protowire.AppendBytes(data, self.Base.Chain[:])
	if self.Key != ([sha256.Size]byte{}) {
		data = protowire.AppendTag(data, 3, protowire.BytesType)
		data = protowire.AppendBytes(data, self.Key[:])
	}
	if self.Offset != 0 {
		data = protowire.AppendTag(data, 4, protowire.VarintType)
		data = protowire.AppendVarint(data, uint64(self.Offset))
	}
	if len(self.Data) != 0 {
		data = protowire.AppendTag(data, 5, protowire.BytesType)
		data = protowire.AppendBytes(data, self.Data)
	}
	if self.Total != 0 {
		data = protowire.AppendTag(data, 6, protowire.VarintType)
		data = protowire.AppendVarint(data, uint64(self.Total))
	}
	if self.ExchangeCount != 0 {
		data = protowire.AppendTag(data, 7, protowire.VarintType)
		data = protowire.AppendVarint(data, uint64(self.ExchangeCount))
	}
	return data
}

// A frame from its proto bytes; a field it does not know is passed over.
func ParseForwarderCommunityHeadFrame(data []byte) (*ForwarderCommunityHeadFrame, error) {
	frame := &ForwarderCommunityHeadFrame{}
	var chainSeen bool
	err := forwarderCommunityFields(data, func(number protowire.Number, value uint64, bytesValue []byte) error {
		switch number {
		case 1:
			frame.Base.Version = value
		case 2:
			if len(bytesValue) != sha256.Size {
				return errors.New("a chain that is not 32 bytes")
			}
			frame.Base.Chain, chainSeen = [sha256.Size]byte(bytesValue), true
		case 3:
			if len(bytesValue) != sha256.Size {
				return errors.New("a key that is not 32 bytes")
			}
			frame.Key = [sha256.Size]byte(bytesValue)
		case 4:
			if 1<<62 < value {
				return errors.New("an offset past any answer")
			}
			frame.Offset = int64(value)
		case 5:
			frame.Data = bytesValue
		case 6:
			if 1<<62 < value {
				return errors.New("a total past any answer")
			}
			frame.Total = int64(value)
		case 7:
			if 1<<31 < value {
				return errors.New("an exchange count past any recording")
			}
			frame.ExchangeCount = int(value)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: a head frame: %w", ErrForwarderCommunityRefused, err)
	}
	if frame.Base.Version == 0 || !chainSeen {
		return nil, fmt.Errorf("%w: a head frame naming no base", ErrForwarderCommunityRefused)
	}
	return frame, nil
}

// One paired device's reach answer (the file's paired row), as proto bytes:
//
//	1 sidecar_id  bytes    the paired device, 16 bytes; absent in the one frame that says no device is paired
//	2 answered    bool     whether it answered this run; one that did not keeps its last answer
//	3 address     string   the answer's derived address, dotted
//	4 derivation  uint64   the i it names
//	5 routes      string   each subnet route the answer names, repeated
type ForwarderCommunityPairedFrame struct {
	SidecarId  Id
	Answered   bool
	Address    string
	Derivation int
	Routes     []string
}

// The frame as proto bytes.
func (self *ForwarderCommunityPairedFrame) Marshal() []byte {
	data := []byte{}
	if self.SidecarId != (Id{}) {
		data = protowire.AppendTag(data, 1, protowire.BytesType)
		data = protowire.AppendBytes(data, self.SidecarId.Bytes())
	}
	if self.Answered {
		data = protowire.AppendTag(data, 2, protowire.VarintType)
		data = protowire.AppendVarint(data, 1)
	}
	if self.Address != "" {
		data = protowire.AppendTag(data, 3, protowire.BytesType)
		data = protowire.AppendString(data, self.Address)
	}
	if self.Derivation != 0 {
		data = protowire.AppendTag(data, 4, protowire.VarintType)
		data = protowire.AppendVarint(data, uint64(self.Derivation))
	}
	for _, route := range self.Routes {
		data = protowire.AppendTag(data, 5, protowire.BytesType)
		data = protowire.AppendString(data, route)
	}
	return data
}

// A frame from its proto bytes; a field it does not know is passed over.
func ParseForwarderCommunityPairedFrame(data []byte) (*ForwarderCommunityPairedFrame, error) {
	frame := &ForwarderCommunityPairedFrame{}
	err := forwarderCommunityFields(data, func(number protowire.Number, value uint64, bytesValue []byte) error {
		switch number {
		case 1:
			sidecarId, err := IdFromBytes(bytesValue)
			if err != nil {
				return err
			}
			frame.SidecarId = sidecarId
		case 2:
			frame.Answered = value != 0
		case 3:
			if 64 < len(bytesValue) {
				return errors.New("an address past 64 bytes")
			}
			frame.Address = string(bytesValue)
		case 4:
			if 1<<16 < value {
				return errors.New("a derivation past any block")
			}
			frame.Derivation = int(value)
		case 5:
			if 64 < len(bytesValue) {
				return errors.New("a route past 64 bytes")
			}
			frame.Routes = append(frame.Routes, string(bytesValue))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: a paired frame: %w", ErrForwarderCommunityRefused, err)
	}
	return frame, nil
}

// Each field of a proto message's bytes, varints by value and length-delimited fields by their bytes; groups and
// fixed-width fields are passed over, as unknown ones are.
func forwarderCommunityFields(data []byte, field func(number protowire.Number, value uint64, bytesValue []byte) error) error {
	for 0 < len(data) {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}
		data = data[n:]
		switch kind {
		case protowire.VarintType:
			value, n := protowire.ConsumeVarint(data)
			if n < 0 {
				return protowire.ParseError(n)
			}
			data = data[n:]
			if err := field(number, value, nil); err != nil {
				return err
			}
		case protowire.BytesType:
			value, n := protowire.ConsumeBytes(data)
			if n < 0 {
				return protowire.ParseError(n)
			}
			data = data[n:]
			if err := field(number, 0, value); err != nil {
				return err
			}
		default:
			n := protowire.ConsumeFieldValue(number, kind, data)
			if n < 0 {
				return protowire.ParseError(n)
			}
			data = data[n:]
		}
	}
	return nil
}

// The key an exchange is recorded under by the role and found under by the replay: SHA-256 over a label, the method,
// the request's path from /evs/v1/ on with its query, so the store's url and the replay's differ in nothing it covers,
// and the body.
func ForwarderCommunityExchangeKey(method string, requestUrl *url.URL, body []byte) [sha256.Size]byte {
	path := requestUrl.RequestURI()
	if index := strings.Index(path, "/evs/v1/"); 0 <= index {
		path = path[index:]
	}
	digest := sha256.New()
	digest.Write([]byte(forwarderCommunityExchangeLabel))
	digest.Write([]byte{0})
	digest.Write([]byte(method))
	digest.Write([]byte{0})
	digest.Write([]byte(path))
	digest.Write([]byte{0})
	digest.Write(body)
	return [sha256.Size]byte(digest.Sum(nil))
}

// A request's body, read whole up to maxByteCount and closed: what its key covers.
func forwarderCommunityRequestBody(request *http.Request, maxByteCount int64) ([]byte, error) {
	if request.Body == nil || request.Body == http.NoBody {
		return nil, nil
	}
	defer request.Body.Close()
	body, err := io.ReadAll(io.LimitReader(request.Body, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(body)) {
		return nil, fmt.Errorf("a request body past %d bytes", maxByteCount)
	}
	return body, nil
}

// What a Forwarder's feed is built over.
type ForwarderCommunityArgs struct {
	NetworkId Id
	// The anchor the hand-off carried: a fed genesis must hash to its genesis_sha256, and entry 1 chain onto it.
	// Required.
	Pending *bridge.Pending
	// The config repo the hand-off named, whose GenRotates and GroupForms alone are taken.
	ConfigRepoId Id
	// The forwarding store, the Forwarder's own, where the feed keeps its records under community- names. Required.
	Store ForwarderStore
	// Nil is DefaultForwarderCommunitySettings.
	Settings *ForwarderCommunitySettings
	Log      Logger
}

// The feed (the file's comment): what one network's sidecar role handed its VPN component, and the readers its
// Forwarder reads it through.
type ForwarderCommunity struct {
	args     *ForwarderCommunityArgs
	settings *ForwarderCommunitySettings
	records  *forwarderRecords
	log      Logger

	stateLock sync.Mutex
	loaded    bool
	// community, hosted, or empty before api answered
	mode string
	// the entries fed and not followed: [first, last], first 0 for none, and the newest's chain
	first     uint64
	last      uint64
	lastChain []byte
}

// A feed over args (the file's comment).
func NewForwarderCommunity(args *ForwarderCommunityArgs) (*ForwarderCommunity, error) {
	if args == nil || args.NetworkId == (Id{}) || args.Pending == nil || len(args.Pending.GetGenesisSha256()) != sha256.Size || args.Store == nil {
		return nil, fmt.Errorf("%w: a forwarder community needs its network, anchor and store", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultForwarderCommunitySettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &ForwarderCommunity{args: args, settings: settings, records: &forwarderRecords{store: args.Store}, log: log}, nil
}

// The feed's settings.
func (self *ForwarderCommunity) Settings() *ForwarderCommunitySettings {
	return self.settings
}

// Whether api answered F's projection with its local_store marker, as far as the store remembers: the feed is on.
func (self *ForwarderCommunity) Community() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false
	}
	return self.mode == forwarderCommunityModeOn
}

// Reads the mode and the range once.
func (self *ForwarderCommunity) loadWithLock() error {
	if self.loaded {
		return nil
	}
	mode, err := self.records.read(forwarderCommunityModeName)
	switch {
	case err == nil:
		self.mode = string(mode)
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return err
	}
	rangeBytes, err := self.records.read(forwarderCommunityRangeName)
	switch {
	case err == nil:
		if len(rangeBytes) != 16+sha256.Size {
			return fmt.Errorf("a feed range of %d bytes", len(rangeBytes))
		}
		self.first, self.last = binary.BigEndian.Uint64(rangeBytes[:8]), binary.BigEndian.Uint64(rangeBytes[8:16])
		self.lastChain = bytes.Clone(rangeBytes[16:])
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return err
	}
	self.loaded = true
	return nil
}

// Keeps the range.
func (self *ForwarderCommunity) writeRangeWithLock() error {
	data := binary.BigEndian.AppendUint64(nil, self.first)
	data = binary.BigEndian.AppendUint64(data, self.last)
	chain := self.lastChain
	if len(chain) != sha256.Size {
		chain = make([]byte, sha256.Size)
	}
	return self.records.write(forwarderCommunityRangeName, append(data, chain...))
}

// Moves the mode to what api answered. Only Community, and its end, is kept in the store, so a Pro or Team network's
// store holds no record of the feed's; turning off drops every record the feed kept, since api serves the log now.
func (self *ForwarderCommunity) setMode(mode string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil || self.mode == mode {
		return
	}
	previous := self.mode
	if mode == forwarderCommunityModeOn || previous == forwarderCommunityModeOn {
		if err := self.records.write(forwarderCommunityModeName, []byte(mode)); err != nil {
			self.log.Warningf("[forward]%s the feed's tier was not kept: %v", self.args.NetworkId, err)
			return
		}
	}
	self.mode = mode
	if previous == forwarderCommunityModeOn && mode == forwarderCommunityModeHosted {
		self.log.Infof("[forward]%s api serves the log again: the Community feed is dropped", self.args.NetworkId)
		if err := self.dropAllWithLock(); err != nil {
			self.log.Warningf("[forward]%s the Community feed was not all dropped: %v", self.args.NetworkId, err)
		}
	}
}

// Removes every record of the feed but its mode.
func (self *ForwarderCommunity) dropAllWithLock() error {
	entries, err := self.args.Store.List("community-")
	if err != nil {
		return err
	}
	var first error
	for _, entry := range entries {
		if entry.Name == forwarderCommunityModeName {
			continue
		}
		if err := self.args.Store.Remove(entry.Name); err != nil && first == nil {
			first = err
		}
	}
	self.first, self.last, self.lastChain = 0, 0, nil
	return first
}

// A page the role handed (the file's comment), held at intake and kept, or refused whole: ErrForwarderCommunityRefused
// for a page past its bounds, off the anchored chain or of a kind the feed does not know, and unless api answered the
// Forwarder's projection read with its local_store marker: while api serves the log, and before api has answered at
// all, so a Pro or Team network's store never holds a record of the feed's. tip is the Forwarder's newest stored
// entry, nil before one.
func (self *ForwarderCommunity) Take(page *ForwarderCommunityPage, tip *bridge.AuthPin) error {
	if page == nil || page.Empty() {
		return nil
	}
	if byteCount := page.ByteCount(); self.settings.ForwardingCommunityPageByteCount < byteCount {
		return fmt.Errorf("%w: a page of %d bytes, past %d", ErrForwarderCommunityRefused, byteCount, self.settings.ForwardingCommunityPageByteCount)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	switch self.mode {
	case forwarderCommunityModeOn:
	case forwarderCommunityModeHosted:
		return fmt.Errorf("%w: api serves this network's log, so no Community page is taken", ErrForwarderCommunityRefused)
	default:
		return fmt.Errorf("%w: api has not yet marked this network's log local_store", ErrForwarderCommunityRefused)
	}
	if 0 < len(page.SignedGenesis) {
		chain := bridge.GenesisChain(page.SignedGenesis)
		if !bytes.Equal(chain[:], self.args.Pending.GetGenesisSha256()) {
			return fmt.Errorf("%w: another genesis than the anchor's", ErrForwarderCommunityRefused)
		}
	}
	// every part checked before anything is kept
	entries, rows, err := self.checkEntriesWithLock(page.Entries, page.Rows, tip)
	if err != nil {
		return err
	}
	gkm, err := self.checkGkm(page.Gkm)
	if err != nil {
		return err
	}
	heads := make([]*ForwarderCommunityHeadFrame, 0, len(page.Heads))
	for _, data := range page.Heads {
		frame, err := ParseForwarderCommunityHeadFrame(data)
		if err != nil {
			return err
		}
		heads = append(heads, frame)
	}
	paired, err := self.checkPaired(page.Paired)
	if err != nil {
		return err
	}

	if 0 < len(page.SignedGenesis) {
		held, err := self.records.read(forwarderCommunityGenesis)
		if err != nil || !bytes.Equal(held, page.SignedGenesis) {
			if err := self.records.write(forwarderCommunityGenesis, page.SignedGenesis); err != nil {
				return err
			}
		}
	}
	if 0 < len(entries) {
		if err := self.keepEntriesWithLock(entries, rows); err != nil {
			return err
		}
	}
	if err := self.keepGkm(gkm); err != nil {
		return err
	}
	for _, frame := range heads {
		if err := self.keepHeadFrame(frame); err != nil {
			return err
		}
	}
	if paired != nil {
		if err := self.keepPaired(paired); err != nil {
			return err
		}
	}
	return nil
}

// A fed entry, parsed, with its chain value.
type forwarderCommunityEntry struct {
	n         uint64
	bytes     []byte
	prevChain []byte
	chain     [sha256.Size]byte
	// a base's rows and the head it names, nil for any other entry
	rows []byte
	base *ForwarderCommunityBase
}

// The page's entries held to the anchored chain (Take's log row), each base with its rows. The first entry continues
// the feed's newest, or is at the Forwarder's next position, which replaces whatever the feed held, or is entry 1 on
// the anchored genesis, or is a base: a retention point, which replaces it too. One at the Forwarder's next position
// that does not chain onto its tip is taken: it is the Forwarder's follow that finds the fork, as in a page of api's
// (head_alarm fork), and keeps nothing of it. Rows no base of the page names, and a base whose rows the page lacks,
// refuse it.
func (self *ForwarderCommunity) checkEntriesWithLock(pageEntries [][]byte, pageRows [][]byte, tip *bridge.AuthPin) ([]*forwarderCommunityEntry, map[[sha256.Size]byte][]byte, error) {
	if len(pageEntries) == 0 {
		if 0 < len(pageRows) {
			return nil, nil, fmt.Errorf("%w: rows with no base", ErrForwarderCommunityRefused)
		}
		return nil, nil, nil
	}
	refused := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrForwarderCommunityRefused, fmt.Sprintf(format, args...))
	}
	rows := map[[sha256.Size]byte][]byte{}
	for _, body := range pageRows {
		rows[sha256.Sum256(body)] = body
	}
	named := map[[sha256.Size]byte]bool{}
	entries := make([]*forwarderCommunityEntry, 0, len(pageEntries))
	for i, entryBytes := range pageEntries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return nil, nil, refused("entry %d does not decode", i)
		}
		if !bytes.Equal(entry.GetNetworkId(), self.args.NetworkId.Bytes()) || len(entry.GetPrevChain()) != sha256.Size || entry.GetN() == 0 {
			return nil, nil, refused("entry %d is another network's or names no prev_chain", i)
		}
		chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			return nil, nil, refused("entry %d: %v", i, err)
		}
		fed := &forwarderCommunityEntry{n: entry.GetN(), bytes: entryBytes, prevChain: entry.GetPrevChain(), chain: chain}
		if 0 < i {
			previous := entries[i-1]
			if fed.n != previous.n+1 {
				return nil, nil, refused("the page skips from %d to %d", previous.n, fed.n)
			}
			if !bytes.Equal(entry.GetPrevChain(), previous.chain[:]) {
				return nil, nil, refused("entry %d does not chain onto the one before", fed.n)
			}
		}
		if entry.GetKind() == bridge.AuthEntryKindBase {
			_, header, err := configParseBase(entry)
			if err != nil || len(header.GetRowsSha256()) != sha256.Size {
				return nil, nil, refused("the base at %d does not parse", fed.n)
			}
			// the head a base names is the one the role reads for it; a base that names none the feed can read, the
			// compile's step 3 holds to its head as it holds api's
			headNamed := header.GetConfigVersion() != 0 && len(header.GetConfigHeadSha256()) == sha256.Size
			rowsSha256 := [sha256.Size]byte(header.GetRowsSha256())
			body, found := rows[rowsSha256]
			if !found {
				return nil, nil, refused("the base at %d comes without its rows", fed.n)
			}
			fed.rows = body
			if headNamed {
				fed.base = &ForwarderCommunityBase{Version: header.GetConfigVersion(), Chain: [sha256.Size]byte(header.GetConfigHeadSha256())}
			}
			named[rowsSha256] = true
		}
		entries = append(entries, fed)
	}
	for rowsSha256 := range rows {
		if !named[rowsSha256] {
			return nil, nil, refused("rows no base of the page names")
		}
	}

	first := entries[0]
	if tip != nil && first.n <= tip.GetVersion() {
		return nil, nil, refused("the page starts at %d, at or below the Forwarder's %d", first.n, tip.GetVersion())
	}
	switch {
	case 0 < self.first && first.n == self.last+1 && bytes.Equal(first.prevChain, self.lastChain):
		// the feed's run, continued
	case tip != nil && first.n == tip.GetVersion()+1:
		// the Forwarder's next position: its follow holds the page to its tip
	case 0 < self.first && first.n == self.last+1:
		return nil, nil, refused("entry %d does not chain onto the feed's %d", first.n, self.last)
	case tip == nil && first.n == 1:
		if !bytes.Equal(first.prevChain, self.args.Pending.GetGenesisSha256()) {
			return nil, nil, refused("entry 1 does not chain onto the anchored genesis")
		}
	case first.rows != nil:
		// a retention point: the run starts again at the base, as api's would
	default:
		return nil, nil, refused("entry %d continues nothing the component holds and is no base", first.n)
	}
	return entries, rows, nil
}

// Keeps checked entries and their bases' rows, and moves the range: a page continuing the feed extends it, any other
// replaces it.
func (self *ForwarderCommunity) keepEntriesWithLock(entries []*forwarderCommunityEntry, _ map[[sha256.Size]byte][]byte) error {
	first, last := entries[0], entries[len(entries)-1]
	continuing := 0 < self.first && first.n == self.last+1 && bytes.Equal(first.prevChain, self.lastChain)
	start := first.n
	if continuing {
		start = self.first
	}
	if self.settings.PendingEntryMaxCount < int(last.n-start+1) {
		return fmt.Errorf("%w: the component holds %d entries its Forwarder has not followed", ErrForwarderCommunityRefused, self.settings.PendingEntryMaxCount)
	}
	if !continuing && 0 < self.first {
		if err := self.dropEntriesWithLock(self.first, self.last); err != nil {
			return err
		}
	}
	var newestBase *ForwarderCommunityBase
	for _, entry := range entries {
		if entry.rows != nil {
			if err := self.records.write(forwarderNumberName(forwarderCommunityRowsPrefix, entry.n), entry.rows); err != nil {
				return err
			}
			if entry.base != nil {
				newestBase = entry.base
			}
		}
		if err := self.records.write(forwarderNumberName(forwarderCommunityLogPrefix, entry.n), entry.bytes); err != nil {
			return err
		}
	}
	self.first, self.last, self.lastChain = start, last.n, bytes.Clone(last.chain[:])
	if err := self.writeRangeWithLock(); err != nil {
		return err
	}
	if newestBase != nil {
		// the head the role reads next, once the component holds none of it
		return self.records.write(forwarderCommunityBaseName, newestBase.Bytes())
	}
	return nil
}

// Removes the fed entries in [from, through] and their rows.
func (self *ForwarderCommunity) dropEntriesWithLock(from uint64, through uint64) error {
	for n := from; 0 < n && n <= through; n += 1 {
		if err := self.args.Store.Remove(forwarderNumberName(forwarderCommunityLogPrefix, n)); err != nil {
			return err
		}
		if err := self.args.Store.Remove(forwarderNumberName(forwarderCommunityRowsPrefix, n)); err != nil {
			return err
		}
	}
	return nil
}

// The feed's answer to a projection read after a position: the genesis from position 0, and the fed entries after it
// within a page's bounds, with the rows of each base among them. What the Forwarder holds, the entries through after, is
// dropped first.
func (self *ForwarderCommunity) read(after uint64) (*ConfigProjection, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	projection := &ConfigProjection{}
	if after == 0 {
		genesis, err := self.records.read(forwarderCommunityGenesis)
		switch {
		case err == nil:
			projection.SignedGenesis = genesis
		case !errors.Is(err, ErrSidecarStoreAbsent):
			return nil, err
		}
	}
	if 0 < self.first && self.first <= after {
		through := min(after, self.last)
		if err := self.dropEntriesWithLock(self.first, through); err != nil {
			return nil, err
		}
		if through == self.last {
			self.first, self.last, self.lastChain = 0, 0, nil
		} else {
			self.first = through + 1
		}
		if err := self.writeRangeWithLock(); err != nil {
			return nil, err
		}
	}
	if self.first == 0 {
		return projection, nil
	}
	byteCount := int64(len(projection.SignedGenesis))
	n := max(after+1, self.first)
	for ; n <= self.last && len(projection.Entries) < self.settings.ProjectionEntryMaxCount; n += 1 {
		entryBytes, err := self.records.read(forwarderNumberName(forwarderCommunityLogPrefix, n))
		if err != nil {
			return nil, fmt.Errorf("the fed entry at %d: %w", n, err)
		}
		rows, err := self.records.read(forwarderNumberName(forwarderCommunityRowsPrefix, n))
		if errors.Is(err, ErrSidecarStoreAbsent) {
			rows, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
		size := int64(len(entryBytes) + len(rows))
		if 0 < len(projection.Entries) && self.settings.ForwardingCommunityPageByteCount < byteCount+size {
			break
		}
		byteCount += size
		projection.Entries = append(projection.Entries, entryBytes)
		if rows != nil {
			projection.Rows = append(projection.Rows, rows)
		}
	}
	projection.More = n <= self.last
	projection.Tip = &bridge.AuthPin{Version: self.last, Chain: bytes.Clone(self.lastChain)}
	return projection, nil
}

// A gkm statement checked at intake: where it is kept.
type forwarderCommunityGkm struct {
	name   string
	signed []byte
	form   bool
}

// The page's gkm statements held to their kinds (the file's gkm row): a GenRotate or GroupForm of the config repo, or a
// DelegationWrap to a Delegation. Their signatures and §10.9's checks are the Forwarder's, at the state it judged.
func (self *ForwarderCommunity) checkGkm(page [][]byte) ([]*forwarderCommunityGkm, error) {
	refused := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrForwarderCommunityRefused, fmt.Sprintf(format, args...))
	}
	checked := make([]*forwarderCommunityGkm, 0, len(page))
	for i, signedBytes := range page {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(signedBytes, signed); err != nil {
			return nil, refused("gkm statement %d does not decode", i)
		}
		switch bridge.SignedType(signed.GetType()) {
		case bridge.SignedType_SIGNED_GEN_ROTATE:
			rotate := &protocol.GenRotate{}
			if err := proto.Unmarshal(signed.GetBody(), rotate); err != nil || rotate.GetGeneration() == 0 {
				return nil, refused("a GenRotate that does not parse")
			}
			groupId, err := IdFromBytes(rotate.GetGroupId())
			if err != nil || !bytes.Equal(rotate.GetRepoId(), self.args.ConfigRepoId.Bytes()) {
				return nil, refused("a GenRotate of another repo")
			}
			checked = append(checked, &forwarderCommunityGkm{name: forwarderCommunityRotateName(groupId, rotate.GetGeneration()), signed: signedBytes})
		case bridge.SignedType_SIGNED_GROUP_FORM:
			form := &protocol.GroupForm{}
			if err := proto.Unmarshal(signed.GetBody(), form); err != nil || !bytes.Equal(form.GetRepoId(), self.args.ConfigRepoId.Bytes()) {
				return nil, refused("a GroupForm of another repo")
			}
			checked = append(checked, &forwarderCommunityGkm{signed: signedBytes, form: true})
		case bridge.SignedType_SIGNED_DELEGATION_WRAP:
			wrap := &protocol.DelegationWrap{}
			if err := proto.Unmarshal(signed.GetBody(), wrap); err != nil || wrap.GetWrap().GetGeneration() == 0 || len(wrap.GetWrap().GetRecipient()) != sha256.Size {
				return nil, refused("a DelegationWrap that does not parse")
			}
			groupId, err := IdFromBytes(wrap.GetWrap().GetGroupId())
			if err != nil {
				return nil, refused("a DelegationWrap naming no group")
			}
			checked = append(checked, &forwarderCommunityGkm{
				name: forwarderCommunityWrapName(groupId, wrap.GetWrap().GetGeneration(), wrap.GetWrap().GetRecipient()), signed: signedBytes,
			})
		default:
			return nil, refused("a gkm statement of type %d", signed.GetType())
		}
	}
	return checked, nil
}

// A group's GenRotate of generation g: one record each, the newest handed kept.
func forwarderCommunityRotateName(groupId Id, generation uint64) string {
	return forwarderCommunityGkmPrefix + "r-" + hex.EncodeToString(groupId.Bytes()) + "-" + fmt.Sprintf("%0*d", forwarderNumberDigits, generation)
}

// A group's DelegationWrap of generation g to a Delegation.
func forwarderCommunityWrapName(groupId Id, generation uint64, delegationId []byte) string {
	return forwarderCommunityGkmPrefix + "w-" + hex.EncodeToString(groupId.Bytes()) + "-" + fmt.Sprintf("%0*d", forwarderNumberDigits, generation) +
		"-" + hex.EncodeToString(delegationId)
}

// Keeps checked gkm statements, within GkmMaxCount and GkmMaxByteCount, the forms as one record in the page's order.
func (self *ForwarderCommunity) keepGkm(checked []*forwarderCommunityGkm) error {
	if len(checked) == 0 {
		return nil
	}
	held, err := self.args.Store.List(forwarderCommunityGkmPrefix)
	if err != nil {
		return err
	}
	count, byteCount := len(held), int64(0)
	sizes := map[string]int64{}
	for _, entry := range held {
		sizes[entry.Name] = entry.ByteCount
		byteCount += entry.ByteCount
	}
	forms := [][]byte{}
	for _, statement := range checked {
		if statement.form {
			forms = append(forms, statement.signed)
			continue
		}
		if size, found := sizes[statement.name]; found {
			byteCount -= size
		} else {
			count += 1
		}
		byteCount += int64(len(statement.signed))
		sizes[statement.name] = int64(len(statement.signed))
	}
	if 0 < len(forms) {
		formsBytes := forwarderCommunityEncodeList(forms)
		byteCount += int64(len(formsBytes)) - sizes[forwarderCommunityFormsName]
		if _, found := sizes[forwarderCommunityFormsName]; !found {
			count += 1
		}
		if err := self.checkGkmBounds(count, byteCount); err != nil {
			return err
		}
		if err := self.records.write(forwarderCommunityFormsName, formsBytes); err != nil {
			return err
		}
	} else if err := self.checkGkmBounds(count, byteCount); err != nil {
		return err
	}
	for _, statement := range checked {
		if statement.form {
			continue
		}
		if held, err := self.records.read(statement.name); err == nil && bytes.Equal(held, statement.signed) {
			continue
		}
		if err := self.records.write(statement.name, statement.signed); err != nil {
			return err
		}
	}
	return nil
}

// Refuses a gkm hand-off past its bounds.
func (self *ForwarderCommunity) checkGkmBounds(count int, byteCount int64) error {
	if self.settings.GkmMaxCount < count || self.settings.GkmMaxByteCount < byteCount {
		return fmt.Errorf("%w: gkm statements past %d or %d bytes", ErrForwarderCommunityRefused, self.settings.GkmMaxCount, self.settings.GkmMaxByteCount)
	}
	return nil
}

// Items, each length-prefixed.
func forwarderCommunityEncodeList(items [][]byte) []byte {
	data := []byte{}
	for _, item := range items {
		data = binary.AppendUvarint(data, uint64(len(item)))
		data = append(data, item...)
	}
	return data
}

// The items of forwarderCommunityEncodeList.
func forwarderCommunityDecodeList(data []byte) ([][]byte, error) {
	items := [][]byte{}
	for 0 < len(data) {
		length, read := binary.Uvarint(data)
		if read <= 0 || uint64(len(data)-read) < length {
			return nil, errors.New("a list record cut short")
		}
		items = append(items, data[read:read+int(length)])
		data = data[read+int(length):]
	}
	return items, nil
}

// The page's paired frames held to their bounds: nil for a page that carries none, which changes nothing, and an empty
// list for the one frame that says no device is paired.
func (self *ForwarderCommunity) checkPaired(page [][]byte) ([]*ForwarderCommunityPairedFrame, error) {
	if len(page) == 0 {
		return nil, nil
	}
	if self.settings.PairedMaxCount < len(page) {
		return nil, fmt.Errorf("%w: past %d paired devices", ErrForwarderCommunityRefused, self.settings.PairedMaxCount)
	}
	frames := make([]*ForwarderCommunityPairedFrame, 0, len(page))
	seen := map[Id]bool{}
	for _, data := range page {
		frame, err := ParseForwarderCommunityPairedFrame(data)
		if err != nil {
			return nil, err
		}
		if frame.SidecarId == (Id{}) {
			if len(page) != 1 {
				return nil, fmt.Errorf("%w: a frame of no device beside others", ErrForwarderCommunityRefused)
			}
			return []*ForwarderCommunityPairedFrame{}, nil
		}
		if seen[frame.SidecarId] || self.settings.PairedRouteMaxCount < len(frame.Routes) {
			return nil, fmt.Errorf("%w: a paired device twice, or past %d routes", ErrForwarderCommunityRefused, self.settings.PairedRouteMaxCount)
		}
		seen[frame.SidecarId] = true
		frames = append(frames, frame)
	}
	return frames, nil
}

// Keeps the paired set, preserving the last answer of each device that did not answer this run.
func (self *ForwarderCommunity) keepPaired(frames []*ForwarderCommunityPairedFrame) error {
	data, err := self.records.read(forwarderCommunityPairedName)
	held := map[Id]*ForwarderCommunityPairedFrame{}
	for _, frame := range forwarderCommunityPairedFramesOf(data) {
		held[frame.SidecarId] = frame
	}
	kept := [][]byte{}
	for _, frame := range frames {
		if !frame.Answered {
			if last := held[frame.SidecarId]; last != nil {
				kept = append(kept, last.Marshal())
			}
			continue
		}
		kept = append(kept, frame.Marshal())
	}
	encoded := forwarderCommunityEncodeList(kept)
	if (err == nil || errors.Is(err, ErrSidecarStoreAbsent)) && bytes.Equal(data, encoded) {
		return nil
	}
	return self.records.write(forwarderCommunityPairedName, encoded)
}

// Reads the tier and its paired answers together so a compile can record the answers it actually used.
func (self *ForwarderCommunity) pairedSnapshot() (bool, []byte, error) {
	if self == nil {
		return false, nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, nil, err
	}
	if self.mode != forwarderCommunityModeOn {
		return false, nil, nil
	}
	data, err := self.records.read(forwarderCommunityPairedName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return true, nil, nil
	}
	return true, data, err
}

// Hashes the paired input. An empty Community set has a digest so records written before this field recompile once.
func forwarderCommunityPairedDigest(community bool, data []byte) []byte {
	if !community {
		return nil
	}
	digest := sha256.Sum256(data)
	return digest[:]
}

// The paired answers kept, in the order handed.
func forwarderCommunityPairedFramesOf(data []byte) []*ForwarderCommunityPairedFrame {
	items, err := forwarderCommunityDecodeList(data)
	if err != nil {
		return nil
	}
	frames := []*ForwarderCommunityPairedFrame{}
	for _, item := range items {
		if frame, err := ParseForwarderCommunityPairedFrame(item); err == nil && frame.SidecarId != (Id{}) && frame.Answered {
			frames = append(frames, frame)
		}
	}
	return frames
}

// Converts a stored snapshot into the paired reach inputs of the bridge compile.
func forwarderCommunityPairedPeersOf(data []byte) []*BridgePairedPeer {
	peers := []*BridgePairedPeer{}
	for _, frame := range forwarderCommunityPairedFramesOf(data) {
		peers = append(peers, &BridgePairedPeer{
			SidecarId: frame.SidecarId, Address: frame.Address, Derivation: frame.Derivation, Routes: frame.Routes,
		})
	}
	return peers
}

// The paired devices' answers the compile takes on Community (the file's paired row). None while the feed is off.
func (self *ForwarderCommunity) PairedPeers() []*BridgePairedPeer {
	community, data, err := self.pairedSnapshot()
	if err != nil || !community {
		return nil
	}
	return forwarderCommunityPairedPeersOf(data)
}

// Supplies the compile's Community inputs and returns the digest of the paired answers it used.
func (self *ForwarderCommunity) compileLocal(local *BridgeCompileLocal) ([]byte, error) {
	community, data, err := self.pairedSnapshot()
	if err != nil || !community {
		return nil, err
	}
	local.Community = true
	local.PairedPeers = forwarderCommunityPairedPeersOf(data)
	return forwarderCommunityPairedDigest(community, data), nil
}

// A recording's name: the base's version, then the first 8 bytes of its chain.
func forwarderCommunityRecordingName(base ForwarderCommunityBase) string {
	return fmt.Sprintf("%0*d-%s", forwarderNumberDigits, base.Version, hex.EncodeToString(base.Chain[:8]))
}

// An exchange's name within its recording: the first 16 bytes of its key.
func forwarderCommunityExchangeName(recording string, key [sha256.Size]byte) string {
	return recording + "-" + hex.EncodeToString(key[:16])
}

// One exchange's state: the bytes of its answer kept so far, and its whole size.
type forwarderCommunityExchange struct {
	received int64
	total    int64
}

func (self *ForwarderCommunity) readExchange(name string) (*forwarderCommunityExchange, error) {
	data, err := self.records.read(forwarderCommunityExchangePrefix + name)
	if err != nil {
		return nil, err
	}
	if len(data) != 16 {
		return nil, fmt.Errorf("an exchange record of %d bytes", len(data))
	}
	return &forwarderCommunityExchange{received: int64(binary.BigEndian.Uint64(data[:8])), total: int64(binary.BigEndian.Uint64(data[8:]))}, nil
}

func (self *ForwarderCommunity) writeExchange(name string, exchange *forwarderCommunityExchange) error {
	data := binary.BigEndian.AppendUint64(nil, uint64(exchange.received))
	data = binary.BigEndian.AppendUint64(data, uint64(exchange.total))
	return self.records.write(forwarderCommunityExchangePrefix+name, data)
}

// The names under prefix.
func (self *ForwarderCommunity) names(prefix string) ([]string, error) {
	entries, err := self.args.Store.List(prefix)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names, nil
}

// Keeps one head frame (the file's heads row): an answer's bytes at the offset its exchange has reached, or, in the
// last frame, the recording whole once every exchange it counts is.
func (self *ForwarderCommunity) keepHeadFrame(frame *ForwarderCommunityHeadFrame) error {
	recording := forwarderCommunityRecordingName(frame.Base)
	if frame.Key == ([sha256.Size]byte{}) {
		return self.completeRecording(frame, recording)
	}
	if frame.Total < 0 || self.settings.HeadMaxByteCount < frame.Total || frame.Offset < 0 || frame.Total < frame.Offset+int64(len(frame.Data)) {
		return fmt.Errorf("%w: a head answer past its bounds", ErrForwarderCommunityRefused)
	}
	name := forwarderCommunityExchangeName(recording, frame.Key)
	exchange, err := self.readExchange(name)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	if frame.Offset == 0 {
		// an answer (re)started: what an earlier hand-off kept of it goes, and a recording's bounds are held as it
		// starts each answer
		parts, err := self.names(forwarderCommunityPartPrefix + name + "-")
		if err != nil {
			return err
		}
		for _, part := range parts {
			if err := self.args.Store.Remove(part); err != nil {
				return err
			}
		}
		if exchange == nil {
			if err := self.checkRecordingBounds(recording, frame.Total); err != nil {
				return err
			}
		}
		exchange = &forwarderCommunityExchange{total: frame.Total}
	}
	if exchange == nil || exchange.received != frame.Offset || exchange.total != frame.Total {
		return fmt.Errorf("%w: a head answer's bytes out of order", ErrForwarderCommunityRefused)
	}
	if 0 < len(frame.Data) {
		part := fmt.Sprintf("%s%s-%0*d", forwarderCommunityPartPrefix, name, forwarderNumberDigits, frame.Offset)
		if err := self.records.write(part, frame.Data); err != nil {
			return err
		}
	}
	exchange.received += int64(len(frame.Data))
	return self.writeExchange(name, exchange)
}

// Refuses a new answer that would take a recording past its bounds, and drops the recordings in flight before it, one
// recording being handed at a time.
func (self *ForwarderCommunity) checkRecordingBounds(recording string, total int64) error {
	names, err := self.names(forwarderCommunityExchangePrefix)
	if err != nil {
		return err
	}
	count, byteCount := 1, total
	stale := map[string]bool{}
	for _, name := range names {
		exchangeName := strings.TrimPrefix(name, forwarderCommunityExchangePrefix)
		if strings.HasPrefix(exchangeName, recording+"-") {
			exchange, err := self.readExchange(exchangeName)
			if err != nil {
				return err
			}
			count, byteCount = count+1, byteCount+exchange.total
			continue
		}
		other := exchangeName[:max(0, strings.LastIndex(exchangeName, "-"))]
		if _, err := self.records.read(forwarderCommunityRecordingPrefix + other); errors.Is(err, ErrSidecarStoreAbsent) {
			stale[other] = true
		}
	}
	if self.settings.HeadExchangeMaxCount < count || self.settings.HeadMaxByteCount < byteCount {
		return fmt.Errorf("%w: a head's answers past %d or %d bytes", ErrForwarderCommunityRefused, self.settings.HeadExchangeMaxCount, self.settings.HeadMaxByteCount)
	}
	for other := range stale {
		if err := self.dropRecording(other); err != nil {
			return err
		}
	}
	return nil
}

// Marks a recording whole when every exchange its last frame counts is, then keeps the newest HeadKeepCount.
func (self *ForwarderCommunity) completeRecording(frame *ForwarderCommunityHeadFrame, recording string) error {
	if frame.ExchangeCount <= 0 {
		return fmt.Errorf("%w: a head's last frame counts no exchange", ErrForwarderCommunityRefused)
	}
	names, err := self.names(forwarderCommunityExchangePrefix + recording + "-")
	if err != nil {
		return err
	}
	whole := 0
	for _, name := range names {
		exchange, err := self.readExchange(strings.TrimPrefix(name, forwarderCommunityExchangePrefix))
		if err != nil {
			return err
		}
		if exchange.received == exchange.total {
			whole += 1
		}
	}
	if whole != frame.ExchangeCount || len(names) != frame.ExchangeCount {
		return fmt.Errorf("%w: a head of %d exchanges, %d of them whole, ended as %d", ErrForwarderCommunityRefused, len(names), whole, frame.ExchangeCount)
	}
	data := frame.Base.Bytes()
	data = binary.BigEndian.AppendUint64(data, uint64(frame.ExchangeCount))
	if err := self.records.write(forwarderCommunityRecordingPrefix+recording, data); err != nil {
		return err
	}
	complete, err := self.names(forwarderCommunityRecordingPrefix)
	if err != nil {
		return err
	}
	// names sort by version: the oldest past the count go
	for len(complete) > self.settings.HeadKeepCount {
		if err := self.dropRecording(strings.TrimPrefix(complete[0], forwarderCommunityRecordingPrefix)); err != nil {
			return err
		}
		complete = complete[1:]
	}
	return nil
}

// Removes a recording: its parts, its exchanges and its mark.
func (self *ForwarderCommunity) dropRecording(recording string) error {
	for _, prefix := range []string{forwarderCommunityPartPrefix, forwarderCommunityExchangePrefix} {
		names, err := self.names(prefix + recording + "-")
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := self.args.Store.Remove(name); err != nil {
				return err
			}
		}
	}
	return self.args.Store.Remove(forwarderCommunityRecordingPrefix + recording)
}

// The whole recording of base's head, false for none: one whose last frame came, of this very chain.
func (self *ForwarderCommunity) recording(base ForwarderCommunityBase) (string, bool) {
	recording := forwarderCommunityRecordingName(base)
	data, err := self.records.read(forwarderCommunityRecordingPrefix + recording)
	if err != nil || len(data) != 8+sha256.Size+8 {
		return "", false
	}
	held, err := ParseForwarderCommunityBase(data[:8+sha256.Size])
	if err != nil || held != base {
		return "", false
	}
	return recording, true
}

// Takes page for forwarder, the Forwarder whose readers this feed stands as (Take, at its tip), hints it to follow and
// compile what the page brought, and answers where it stands then. Before api has answered its projection read, any
// page hints it too, so the next run finds the tier known.
func (self *ForwarderCommunity) TakeFor(forwarder *Forwarder, page *ForwarderCommunityPage) (*ForwarderCommunityStanding, error) {
	if forwarder == nil {
		return nil, ErrForwarderClosed
	}
	if err := self.Take(page, forwarder.Status().Tip); err != nil {
		return nil, err
	}
	standing := self.StandingOf(forwarder)
	if (page != nil && !page.Empty()) || (!standing.Community && !standing.Hosted) {
		forwarder.ReceiveHint(0)
	}
	return standing, nil
}

// Where the component stands with forwarder (Standing at its tip), with the newest generation it holds.
func (self *ForwarderCommunity) StandingOf(forwarder *Forwarder) *ForwarderCommunityStanding {
	standing := self.Standing(forwarder.Status().Tip)
	for generation := uint64(1); generation <= uint64(self.settings.GkmMaxCount); generation += 1 {
		if forwarder.RepoKeyAt(generation) == nil {
			break
		}
		standing.NewestGeneration = generation
	}
	return standing
}

// Where the component stands (ForwarderCommunityStanding), tip being the Forwarder's newest stored entry.
func (self *ForwarderCommunity) Standing(tip *bridge.AuthPin) *ForwarderCommunityStanding {
	standing := &ForwarderCommunityStanding{PageByteCount: self.settings.ForwardingCommunityPageByteCount}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.loadWithLock() == nil {
			standing.Community = self.mode == forwarderCommunityModeOn
			standing.Hosted = self.mode == forwarderCommunityModeHosted
		}
	}()
	if tip != nil {
		standing.Tip = proto.Clone(tip).(*bridge.AuthPin)
	}
	// the Forwarder's heads, head/<v>-<sha hex>, and the whole recordings
	if entries, err := self.args.Store.List(forwarderHeadPrefix); err == nil {
		for _, entry := range entries {
			version, chainHex, found := strings.Cut(strings.TrimPrefix(entry.Name, forwarderHeadPrefix), "-")
			chain, err := hex.DecodeString(chainHex)
			n, numberErr := strconv.ParseUint(version, 10, 64)
			if found && err == nil && numberErr == nil && len(chain) == sha256.Size {
				standing.Heads = append(standing.Heads, ForwarderCommunityBase{Version: n, Chain: [sha256.Size]byte(chain)})
			}
		}
	}
	if names, err := self.names(forwarderCommunityRecordingPrefix); err == nil {
		for _, name := range names {
			data, err := self.records.read(name)
			if err != nil || len(data) != 8+sha256.Size+8 {
				continue
			}
			if base, err := ParseForwarderCommunityBase(data[:8+sha256.Size]); err == nil && !slices.Contains(standing.Heads, base) {
				standing.Heads = append(standing.Heads, base)
			}
		}
	}
	if data, err := self.records.read(forwarderCommunityBaseName); err == nil {
		if base, err := ParseForwarderCommunityBase(data); err == nil && !slices.Contains(standing.Heads, base) {
			standing.Wanted = &base
		}
	}
	return standing
}

// Whether err is api's local_store marker on the projection route: its 409 with that code.
func forwarderCommunityLocalStore(err error) bool {
	var apiError *SidecarApiError
	return errors.As(err, &apiError) && apiError.Status == http.StatusConflict && apiError.Code == forwarderCommunityLocalStoreCode
}

// The Forwarder's projection reader over api's (the file's tier row).
func (self *ForwarderCommunity) Projection(api ConfigProjectionReader) ConfigProjectionReader {
	return &forwarderCommunityProjection{community: self, api: api}
}

type forwarderCommunityProjection struct {
	community *ForwarderCommunity
	api       ConfigProjectionReader
}

// api's page where api serves the log; on its local_store marker, or with api out of reach on a network it marked,
// the feed's.
func (self *forwarderCommunityProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection, err := self.api.ReadConfigProjection(ctx, after)
	switch {
	case err == nil:
		self.community.setMode(forwarderCommunityModeHosted)
		return projection, nil
	case forwarderCommunityLocalStore(err):
		self.community.setMode(forwarderCommunityModeOn)
		return self.community.read(after)
	case self.community.Community() && ctx.Err() == nil:
		// a Community network's pages need no api: the role's are read as they stand
		if self.community.log.V(1).Enabled() {
			self.community.log.Infof("[forward]%s api did not answer the projection, so the Community feed is read: %v", self.community.args.NetworkId, err)
		}
		return self.community.read(after)
	}
	return nil, err
}

// The Forwarder's gkm reader over gkm's (the file's gkm row).
func (self *ForwarderCommunity) Gkm(gkm ForwarderGkm) ForwarderGkm {
	return &forwarderCommunityGkmReader{community: self, gkm: gkm}
}

type forwarderCommunityGkmReader struct {
	community *ForwarderCommunity
	gkm       ForwarderGkm
}

var (
	_ ForwarderGkm           = (*forwarderCommunityGkmReader)(nil)
	_ forwarderGkmJudged     = (*forwarderCommunityGkmReader)(nil)
	_ ConfigHeadAnchorReader = (*forwarderCommunityHeads)(nil)
)

// The judged state goes on to gkm's reader where it takes one.
func (self *forwarderCommunityGkmReader) judgedState(state *ConfigState, sidecarId Id, now time.Time) {
	if judged, ok := self.gkm.(forwarderGkmJudged); ok {
		judged.judgedState(state, sidecarId, now)
	}
}

// gkm's, or on Community the fed GenRotates after since, in order, as far as they run unbroken.
func (self *forwarderCommunityGkmReader) Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	if !self.community.Community() {
		if self.gkm == nil {
			return nil, ErrGkmUnavailable
		}
		return self.gkm.Generations(ctx, repoId, groupId, since)
	}
	reply := &protocol.GkmGenerationsReply{}
	if repoId != self.community.args.ConfigRepoId {
		return reply, nil
	}
	for generation := since + 1; len(reply.Generations) < self.community.settings.GkmMaxCount; generation += 1 {
		signed, err := self.community.readSigned(forwarderCommunityRotateName(groupId, generation))
		if errors.Is(err, ErrSidecarStoreAbsent) {
			break
		}
		if err != nil {
			return nil, err
		}
		reply.Generations = append(reply.Generations, signed)
	}
	return reply, nil
}

// gkm's, or on Community the fed DelegationWraps of generation to the Delegation the query names.
func (self *forwarderCommunityGkmReader) Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	if !self.community.Community() {
		if self.gkm == nil {
			return nil, ErrGkmUnavailable
		}
		return self.gkm.Wraps(ctx, repoId, groupId, generation, query)
	}
	reply := &protocol.GkmWrapsReply{}
	recipient := ""
	if query != nil {
		recipient = query.Recipient
	}
	hexId, found := strings.CutPrefix(recipient, forwarderCommunityDelegationRecipient)
	delegationId, err := hex.DecodeString(hexId)
	if !found || err != nil || len(delegationId) != sha256.Size || repoId != self.community.args.ConfigRepoId {
		return reply, nil
	}
	signed, err := self.community.readSigned(forwarderCommunityWrapName(groupId, generation, delegationId))
	switch {
	case err == nil:
		reply.Wraps = append(reply.Wraps, signed)
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return nil, err
	}
	return reply, nil
}

// gkm's, or on Community the fed GroupForms, in the order handed.
func (self *forwarderCommunityGkmReader) Forms(ctx context.Context, repoId Id) (*protocol.GkmFormsReply, error) {
	if !self.community.Community() {
		if self.gkm == nil {
			return nil, ErrGkmUnavailable
		}
		return self.gkm.Forms(ctx, repoId)
	}
	reply := &protocol.GkmFormsReply{}
	if repoId != self.community.args.ConfigRepoId {
		return reply, nil
	}
	data, err := self.community.records.read(forwarderCommunityFormsName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return reply, nil
	}
	if err != nil {
		return nil, err
	}
	items, err := forwarderCommunityDecodeList(data)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(item, signed); err != nil {
			return nil, err
		}
		reply.Forms = append(reply.Forms, signed)
	}
	return reply, nil
}

// A fed Signed, ErrSidecarStoreAbsent for none.
func (self *ForwarderCommunity) readSigned(name string) (*bridge.Signed, error) {
	data, err := self.records.read(name)
	if err != nil {
		return nil, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(data, signed); err != nil {
		return nil, err
	}
	return signed, nil
}

// The Forwarder's head reader over api's (the file's heads row): api's reader where api serves the log; on Community a
// fresh forwarding head reader of args, its EvsUrl, Transport, ServiceToken and Store the replay's, over the recording
// of the base's head the role handed.
func (self *ForwarderCommunity) Heads(api ConfigHeadReader, args *ForwardingConfigHeadsArgs) ConfigHeadReader {
	return &forwarderCommunityHeads{community: self, api: api, args: args}
}

type forwarderCommunityHeads struct {
	community *ForwarderCommunity
	api       ConfigHeadReader
	args      *ForwardingConfigHeadsArgs
	// one replay at a time: each starts from what it wipes
	replayLock sync.Mutex
}

// api's reader's; on Community a head is read at its anchor alone, as a forwarding role's reader reads one.
func (self *forwarderCommunityHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if !self.community.Community() {
		if self.api == nil {
			return nil, fmt.Errorf("%w: no head reader", ErrConfigHeadUnavailable)
		}
		return self.api.ReadConfigHead(ctx, configVersion, configHeadSha256)
	}
	return nil, fmt.Errorf("%w: a Community head is read at its anchor alone", ErrConfigHeadUnavailable)
}

// api's reader's at anchor, or a plain read where it reads none; on Community the replay of the recording the role
// handed, which withholds where none is whole.
func (self *forwarderCommunityHeads) ReadConfigHeadAtAnchor(ctx context.Context, configVersion uint64, configHeadSha256 []byte, anchor ConfigHeadAnchor) (*ConfigHead, error) {
	if !self.community.Community() {
		if self.api == nil {
			return nil, fmt.Errorf("%w: no head reader", ErrConfigHeadUnavailable)
		}
		if anchorHeads, ok := self.api.(ConfigHeadAnchorReader); ok {
			return anchorHeads.ReadConfigHeadAtAnchor(ctx, configVersion, configHeadSha256, anchor)
		}
		return self.api.ReadConfigHead(ctx, configVersion, configHeadSha256)
	}
	if len(configHeadSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a config_head_sha256 of %d bytes", ErrConfigHeadMismatch, len(configHeadSha256))
	}
	if self.args == nil {
		return nil, fmt.Errorf("%w: no head reader", ErrConfigHeadUnavailable)
	}
	base := ForwarderCommunityBase{Version: configVersion, Chain: [sha256.Size]byte(configHeadSha256)}
	recording, found := self.community.recording(base)
	if !found {
		return nil, fmt.Errorf("%w: the sidecar role has handed no head of the base at %d yet", ErrConfigHeadUnavailable, configVersion)
	}
	self.replayLock.Lock()
	defer self.replayLock.Unlock()
	store := &forwarderCommunityPrefixStore{store: self.community.args.Store, prefix: forwarderCommunityReplayPrefix}
	// what an earlier replay kept of the ref goes, so this one asks what the role's fresh reader asked
	if err := store.removeAll(forwardingConfigHeadsStorePrefix + "pins/"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	if err := store.removeAll(forwardingConfigHeadsStorePrefix + "reads/"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	replayArgs := *self.args
	replayArgs.EvsUrl = forwarderCommunityReplayUrl
	replayArgs.Transport = &forwarderCommunityReplay{community: self.community, recording: recording}
	replayArgs.ServiceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
		return "community", nil
	}
	replayArgs.Store = store
	reader, err := NewForwardingConfigHeads(&replayArgs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	return reader.ReadConfigHeadAtAnchor(ctx, configVersion, configHeadSha256, anchor)
}

// A recording as the replaying reader's transport: each request answered 200 with the bytes the role's read was
// answered, streamed a record at a time; a request it does not hold fails, as an evs out of reach would.
type forwarderCommunityReplay struct {
	community *ForwarderCommunity
	recording string
}

func (self *forwarderCommunityReplay) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := forwarderCommunityRequestBody(request, self.community.settings.RequestMaxByteCount)
	if err != nil {
		return nil, err
	}
	key := ForwarderCommunityExchangeKey(request.Method, request.URL, body)
	name := forwarderCommunityExchangeName(self.recording, key)
	exchange, err := self.community.readExchange(name)
	if err != nil || exchange.received != exchange.total {
		return nil, errForwarderCommunityNotHanded
	}
	parts, err := self.community.names(forwarderCommunityPartPrefix + name + "-")
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{},
		Body:          &forwarderCommunityPartsReader{store: self.community.args.Store, names: parts},
		ContentLength: exchange.total,
		Request:       request,
	}, nil
}

// The parts of an answer, read in order, one record open at a time.
type forwarderCommunityPartsReader struct {
	store   ForwarderStore
	names   []string
	current io.ReadCloser
}

func (self *forwarderCommunityPartsReader) Read(p []byte) (int, error) {
	for {
		if self.current == nil {
			if len(self.names) == 0 {
				return 0, io.EOF
			}
			reader, err := self.store.Open(self.names[0])
			if err != nil {
				return 0, err
			}
			self.current, self.names = reader, self.names[1:]
		}
		n, err := self.current.Read(p)
		if errors.Is(err, io.EOF) {
			self.current.Close()
			self.current = nil
			if 0 < n {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (self *forwarderCommunityPartsReader) Close() error {
	if self.current != nil {
		err := self.current.Close()
		self.current = nil
		return err
	}
	return nil
}

// The forwarding store under a prefix, its names still two segments at most: what the replaying head reader keeps.
type forwarderCommunityPrefixStore struct {
	store  ForwarderStore
	prefix string
}

var _ ForwarderStore = (*forwarderCommunityPrefixStore)(nil)

func (self *forwarderCommunityPrefixStore) Open(name string) (io.ReadCloser, error) {
	return self.store.Open(self.prefix + name)
}

func (self *forwarderCommunityPrefixStore) Create(name string) (SidecarStoreWriter, error) {
	return self.store.Create(self.prefix + name)
}

func (self *forwarderCommunityPrefixStore) Remove(name string) error {
	return self.store.Remove(self.prefix + name)
}

func (self *forwarderCommunityPrefixStore) List(prefix string) ([]SidecarStoreEntry, error) {
	entries, err := self.store.List(self.prefix + prefix)
	if err != nil {
		return nil, err
	}
	listed := make([]SidecarStoreEntry, 0, len(entries))
	for _, entry := range entries {
		entry.Name = strings.TrimPrefix(entry.Name, self.prefix)
		listed = append(listed, entry)
	}
	return listed, nil
}

// Removes every record under prefix.
func (self *forwarderCommunityPrefixStore) removeAll(prefix string) error {
	entries, err := self.List(prefix)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := self.Remove(entry.Name); err != nil {
			return err
		}
	}
	return nil
}
