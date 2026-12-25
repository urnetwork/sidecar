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
//	          unchanged, byte for byte, whatever a role hands, and once api has served the log a page is refused. The
//	          log api serves then may be another store's, moved up before this device joined it, so the tier's record
//	          stays, and with it the device's leave to join (ForwarderStoreHeldLocally), until api's log has shown
//	          itself the anchored one: its Genesis, or an entry of api's the sink stands on (noteServedAnchor)
//	store     every page names the log it was read from by its Genesis chain. One of another log than the anchored one is
//	          another store's, which this device joined while the component still waits for that store's hand-off (owner
//	          decision 816): it is refused, an empty one too, and nothing of it is judged, so a device that changes its
//	          store raises no fork. A page that names no log, an older role's, is held to the chain alone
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
//	paired    the devices this island is paired with, each with the reach it answered the role, signed by that device
//	          for this one (pairing_statement.go), since the stream that proved an answer to the role proves nothing
//	          here. A page carries the whole set, so a device it does not name is paired no more; one that did not
//	          answer keeps its last answer. Each compile checks every answer again at its verified state, under the
//	          key this island's row of the device names, for the pairing of the two: an answer that does not check
//	          routes nothing. No socket name, token or key of the paired device comes with it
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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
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
	forwarderCommunityModeOn      = "community"
	forwarderCommunityModeHosted  = "hosted"
	forwarderCommunityModeRefused = "refused"
)

// The prefix of a wrap query's recipient that names a Delegation (forwarderWrapRecipient).
const forwarderCommunityDelegationRecipient = "d:"

// The url the replaying head reader reads at, which no request leaves for (forwarderCommunityReplay).
const forwarderCommunityReplayUrl = "https://community.forwarding.invalid"

// The label the exchange keys are hashed under.
const forwarderCommunityExchangeLabel = "UR forwarding community exchange 1"

// The minimum supported page size on both sides of the hand-off.
const forwarderCommunityMinPageBytes = 4096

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
	// The most paired devices, the most routes one answer may name, and the most bytes the kept answers take: 64, 256
	// and 2 MiB.
	PairedMaxCount      int
	PairedRouteMaxCount int
	PairedMaxByteCount  int64
	// How far ahead of this device's clock a paired answer may be issued: 10 min.
	PairedIssuedSkew time.Duration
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
		PairedMaxByteCount:               2 * 1024 * 1024,
		PairedIssuedSkew:                 10 * time.Minute,
	}
}

// Refuses settings the feed cannot run by.
func (self *ForwarderCommunitySettings) Validate() error {
	switch {
	case self.ForwardingCommunityPageByteCount < forwarderCommunityMinPageBytes || self.ProjectionEntryMaxCount <= 0 || self.PendingEntryMaxCount <= 0:
		return fmt.Errorf("%w: a forwarder community's page bounds", errInvalidSettings)
	case self.HeadMaxByteCount <= 0 || self.HeadExchangeMaxCount <= 0 || self.HeadKeepCount <= 0 || self.RequestMaxByteCount <= 0:
		return fmt.Errorf("%w: a forwarder community's head bounds", errInvalidSettings)
	case self.GkmMaxCount <= 0 || self.GkmMaxByteCount <= 0 || self.PairedMaxCount <= 0 || self.PairedRouteMaxCount < 0 || self.PairedMaxByteCount <= 0 || self.PairedIssuedSkew < 0:
		return fmt.Errorf("%w: a forwarder community's gkm or paired bounds", errInvalidSettings)
	}
	return nil
}

// One page a sidecar role hands its VPN component (the device RPC's ForwardingCommunity), each field proto bytes.
type ForwarderCommunityPage struct {
	// The Genesis chain C_0 of the log the page's store holds (StorageStoreRef.GenesisSha256), by which the component
	// tells another store's page from a fork of its own store's log; nil from an older role. No part of what the page
	// carries: Empty and ByteCount leave it out.
	GenesisSha256 []byte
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
	// The group serving any carried GenRotates on this page. An index hint only.
	// The Forwarder verifies the signed forms and each carried statement itself.
	GkmGroup []byte
	// The whole paired set (ForwarderCommunityPairedFrame), nil where the page says nothing of it. One empty frame says
	// that no device is paired.
	Paired [][]byte
}

// What the page carries, in bytes.
func (self *ForwarderCommunityPage) ByteCount() int64 {
	count := int64(len(self.SignedGenesis)) + int64(len(self.GkmGroup))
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
		len(self.Gkm) == 0 && len(self.GkmGroup) == 0 && len(self.Paired) == 0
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
//	8 begin      bool     first answer of a fresh read, replacing any partial recording of this base
type ForwarderCommunityHeadFrame struct {
	Base          ForwarderCommunityBase
	Key           [sha256.Size]byte
	Offset        int64
	Data          []byte
	Total         int64
	ExchangeCount int
	Begin         bool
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
	if self.Begin {
		data = protowire.AppendTag(data, 8, protowire.VarintType)
		data = protowire.AppendVarint(data, 1)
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
			if 1<<31 <= value {
				return errors.New("an exchange count past any recording")
			}
			frame.ExchangeCount = int(value)
		case 8:
			if value != 1 {
				return errors.New("an invalid start of a recording")
			}
			frame.Begin = true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: a head frame: %w", ErrForwarderCommunityRefused, err)
	}
	if frame.Base.Version == 0 || !chainSeen {
		return nil, fmt.Errorf("%w: a head frame naming no base", ErrForwarderCommunityRefused)
	}
	if frame.Key == ([sha256.Size]byte{}) {
		if frame.ExchangeCount == 0 || frame.Begin || frame.Total != 0 || frame.Offset != 0 || len(frame.Data) != 0 {
			return nil, fmt.Errorf("%w: an invalid end of a recording", ErrForwarderCommunityRefused)
		}
	} else if frame.ExchangeCount != 0 || frame.Begin && frame.Offset != 0 ||
		frame.Total-frame.Offset < int64(len(frame.Data)) || len(frame.Data) == 0 && frame.Total != 0 {
		return nil, fmt.Errorf("%w: an invalid answer frame", ErrForwarderCommunityRefused)
	}
	return frame, nil
}

// One paired device's reach answer (the file's paired row), as proto bytes:
//
//	1 sidecar_id   bytes    the paired device, 16 bytes; absent in the one frame that says no device is paired
//	6 signed_reach bytes    the Signed PairedReach it answered with, verbatim; absent where it did not answer this run,
//	                        which keeps its last answer
//
// 2 to 5 carried an answer in the clear, which nothing here could check. They are passed over as unknown fields are.
type ForwarderCommunityPairedFrame struct {
	SidecarId   Id
	SignedReach []byte
}

// The field numbers of a paired frame.
const (
	forwarderCommunityPairedFieldSidecarId   = 1
	forwarderCommunityPairedFieldSignedReach = 6
)

// The frame as proto bytes.
func (self *ForwarderCommunityPairedFrame) Marshal() []byte {
	data := []byte{}
	if self.SidecarId != (Id{}) {
		data = protowire.AppendTag(data, forwarderCommunityPairedFieldSidecarId, protowire.BytesType)
		data = protowire.AppendBytes(data, self.SidecarId.Bytes())
	}
	if 0 < len(self.SignedReach) {
		data = protowire.AppendTag(data, forwarderCommunityPairedFieldSignedReach, protowire.BytesType)
		data = protowire.AppendBytes(data, self.SignedReach)
	}
	return data
}

// A frame from its proto bytes; a field it does not know is passed over.
func ParseForwarderCommunityPairedFrame(data []byte) (*ForwarderCommunityPairedFrame, error) {
	frame := &ForwarderCommunityPairedFrame{}
	err := forwarderCommunityFields(data, func(number protowire.Number, value uint64, bytesValue []byte) error {
		switch number {
		case forwarderCommunityPairedFieldSidecarId:
			sidecarId, err := IdFromBytes(bytesValue)
			if err != nil {
				return err
			}
			frame.SidecarId = sidecarId
		case forwarderCommunityPairedFieldSignedReach:
			frame.SignedReach = bytes.Clone(bytesValue)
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
	// Nil is RealClock.
	Clock Clock
	Log   Logger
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
	// The mode last committed to the sealed store, so a failed withdrawal is retried.
	persistedMode string
	// the entries fed and not followed: [first, last], first 0 for none, and the newest's chain
	first     uint64
	last      uint64
	lastChain []byte
	// A replay can finish after the role has replaced its recording.
	recordingRevision uint64
	rejectedRecording string
	// A GKM page arrived since the last successful follow, possibly at an unchanged log pin.
	gkmHanded bool
}

// A feed over args (the file's comment).
func NewForwarderCommunity(args *ForwarderCommunityArgs) (*ForwarderCommunity, error) {
	if args == nil || args.NetworkId == (Id{}) || !bytes.Equal(args.Pending.GetNetworkId(), args.NetworkId.Bytes()) || len(args.Pending.GetGenesisSha256()) != sha256.Size || args.Store == nil {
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

// Whether the log store's records follow is one the network's own devices hold (the file's tier row). Such a log is one
// store's, which a device leaves when it joins another store of its network, where a hosted network has one log for good
// (owner decision 816). It is judged by the log anchored, never by api's latest answer: after an upgrade api serves the
// log of whichever store moved up first, which an island still outside it joins, and a component on that island hears of
// the hosted log before its device does. So api's marker, once kept, answers true until api has served the anchored log
// itself (anchorServed), a refused client's store included. A store api never marked answers false.
func ForwarderStoreHeldLocally(store ForwarderStore) (bool, error) {
	reader, err := store.Open(forwarderCommunityModeName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// read to its end, so a record that does not open is an error and never a yes
	mode, err := io.ReadAll(reader)
	if err := errors.Join(err, reader.Close()); err != nil {
		return false, err
	}
	return slices.Contains([]string{forwarderCommunityModeOn, forwarderCommunityModeHosted, forwarderCommunityModeRefused}, string(mode)), nil
}

// Whether api serves a log now that it has not yet shown to be the anchored one, on a store its marker was kept for.
func (self *ForwarderCommunity) anchorUnserved() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false
	}
	return self.mode == forwarderCommunityModeHosted && self.persistedMode != ""
}

// api serves the anchored log itself: the store moved up whole, which keeps its Genesis, so its network has one log from
// here on and the store holds no record of a tier, as a hosted network's never does.
func (self *ForwarderCommunity) anchorServed() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	if self.mode != forwarderCommunityModeHosted || self.persistedMode == "" {
		return nil
	}
	if err := self.args.Store.Remove(forwarderCommunityModeName); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	self.persistedMode = ""
	return nil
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
		self.persistedMode = self.mode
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

// Moves the mode to what api answered. Only Community, and its end until api has served the anchored log
// (anchorServed), is kept in the store, so a Pro or Team network's store holds no record of the feed's; turning off drops
// every record the feed kept, since api serves the log now.
func (self *ForwarderCommunity) setMode(mode string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	if mode == forwarderCommunityModeOn {
		if self.mode == mode {
			return nil
		}
		// A previous tier or credential must never supply the new run's answers,
		// including records left behind by a failed withdrawal.
		if self.mode != "" || self.persistedMode != "" {
			if err := self.dropAllWithLock(); err != nil {
				return err
			}
		}
		if err := self.records.write(forwarderCommunityModeName, []byte(mode)); err != nil {
			return err
		}
		self.persistedMode, self.mode = mode, mode
		return nil
	}
	// Stop serving the old feed even if persistence fails. A later API answer
	// retries the durable withdrawal. A hosted-only store needs no record.
	self.mode = mode
	self.gkmHanded = false
	if self.persistedMode == "" || self.persistedMode == mode {
		return nil
	}
	if err := self.records.write(forwarderCommunityModeName, []byte(mode)); err != nil {
		return err
	}
	self.persistedMode = mode
	return self.dropAllWithLock()
}

// Removes every record of the feed but its mode.
func (self *ForwarderCommunity) dropAllWithLock() error {
	self.recordingRevision += 1
	self.rejectedRecording = ""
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
// all, so a Pro or Team network's store never holds a record of the feed's. A page of another store's log is refused
// whether or not it carries anything (the file's store row). tip is the Forwarder's newest stored entry, nil before one.
func (self *ForwarderCommunity) Take(page *ForwarderCommunityPage, tip *bridge.AuthPin) error {
	if page != nil && len(page.GenesisSha256) != 0 && !bytes.Equal(page.GenesisSha256, self.args.Pending.GetGenesisSha256()) {
		return fmt.Errorf("%w: a page of another store's log than the anchored one", ErrForwarderCommunityRefused)
	}
	if page == nil || page.Empty() {
		return nil
	}
	if len(page.Entries) > self.settings.PendingEntryMaxCount || len(page.Rows) > len(page.Entries) ||
		len(page.Gkm) > self.settings.GkmMaxCount || len(page.Heads)-1 > self.settings.HeadExchangeMaxCount {
		return fmt.Errorf("%w: too many records in a page", ErrForwarderCommunityRefused)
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
	gkm, err := self.checkGkm(page.Gkm, page.GkmGroup)
	if err != nil {
		return err
	}
	heads := make([]*ForwarderCommunityHeadFrame, 0, len(page.Heads))
	for i, data := range page.Heads {
		frame, err := ParseForwarderCommunityHeadFrame(data)
		if err != nil {
			return err
		}
		if frame.Begin && i != 0 || frame.ExchangeCount != 0 && i != len(page.Heads)-1 ||
			i != 0 && frame.Base != heads[0].Base || self.settings.HeadMaxByteCount < frame.Total ||
			self.settings.HeadExchangeMaxCount < frame.ExchangeCount {
			return fmt.Errorf("%w: a head frame outside its recording", ErrForwarderCommunityRefused)
		}
		heads = append(heads, frame)
	}
	if err := self.checkHeadFrames(heads); err != nil {
		return err
	}
	paired, err := self.checkPaired(page.Paired)
	if err != nil {
		return err
	}
	forms, err := self.prepareGkm(gkm)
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
	if err := self.keepGkm(gkm, forms); err != nil {
		return err
	}
	if len(heads) != 0 {
		self.recordingRevision += 1
		if err := self.dropStaleRecordings(forwarderCommunityRecordingName(heads[0].Base)); err != nil {
			return err
		}
	}
	for _, frame := range heads {
		if err := self.keepHeadFrame(frame); err != nil {
			return err
		}
	}
	if len(page.Paired) != 0 {
		if err := self.keepPaired(paired); err != nil {
			return err
		}
	}
	if len(gkm) != 0 {
		self.gkmHanded = true
	}
	return nil
}

// A successful follow takes the hint once for all the GKM pages that arrived. A withdrawal clears it.
func (self *ForwarderCommunity) takeGkmHint() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	handed := self.gkmHanded
	self.gkmHanded = false
	return handed && self.mode == forwarderCommunityModeOn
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
	start := first.n
	if self.first != 0 && first.n == self.last+1 && bytes.Equal(first.prevChain, self.lastChain) {
		start = self.first
	}
	if entries[len(entries)-1].n-start >= uint64(self.settings.PendingEntryMaxCount) {
		return nil, nil, refused("too many entries pending follow")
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
	if self.mode != forwarderCommunityModeOn {
		return nil, ErrForwarderCommunityRefused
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
func (self *ForwarderCommunity) checkGkm(page [][]byte, serving []byte) ([]*forwarderCommunityGkm, error) {
	refused := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrForwarderCommunityRefused, fmt.Sprintf(format, args...))
	}
	var listing Id
	if len(serving) != 0 {
		var err error
		listing, err = IdFromBytes(serving)
		if err != nil || listing == (Id{}) {
			return nil, refused("an invalid generation listing group")
		}
	}
	carried := false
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
			if listing != (Id{}) && listing != groupId {
				// Keep the original signature and group in the object. Only a
				// verified GroupForm can make this listing usable at compile.
				groupId, carried = listing, true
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
			if err != nil || listing != (Id{}) && groupId != listing {
				return nil, refused("a DelegationWrap naming no group")
			}
			checked = append(checked, &forwarderCommunityGkm{
				name: forwarderCommunityWrapName(groupId, wrap.GetWrap().GetGeneration(), wrap.GetWrap().GetRecipient()), signed: signedBytes,
			})
		default:
			return nil, refused("a gkm statement of type %d", signed.GetType())
		}
	}
	if listing != (Id{}) && !carried {
		return nil, refused("a listing group without a carried rotation")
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

// Checks the complete GKM write set before any of the page's records are committed.
func (self *ForwarderCommunity) prepareGkm(checked []*forwarderCommunityGkm) ([]byte, error) {
	if len(checked) == 0 {
		return nil, nil
	}
	held, err := self.args.Store.List(forwarderCommunityGkmPrefix)
	if err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	for _, entry := range held {
		if entry.ByteCount < 0 {
			return nil, fmt.Errorf("%w: a negative gkm record size", ErrForwarderCommunityRefused)
		}
		sizes[entry.Name] = entry.ByteCount
	}
	heldSize, heldForms := sizes[forwarderCommunityFormsName]
	delete(sizes, forwarderCommunityFormsName)
	var forms [][]byte
	for _, statement := range checked {
		if statement.form {
			forms = append(forms, statement.signed)
		} else {
			sizes[statement.name] = int64(len(statement.signed))
		}
	}
	// Charge each statement in the resulting list, including when only a rotation or wrap changes. A replacement
	// supersedes the previous record. Reserve space for the form length prefixes before packing the list.
	remaining := self.settings.GkmMaxCount - len(sizes)
	left := self.settings.GkmMaxByteCount
	if remaining < len(forms) {
		return nil, fmt.Errorf("%w: too many gkm statements", ErrForwarderCommunityRefused)
	}
	for name, size := range sizes {
		if size == 0 {
			// Some stores have no size for an existing record.
			record, err := self.args.Store.Open(name)
			if err != nil {
				return nil, err
			}
			size, err = io.Copy(io.Discard, io.LimitReader(record, left))
			if err == nil && size == left {
				err = forwarderCommunityCheckEnd(record)
			}
			record.Close()
			if err != nil {
				return nil, err
			}
		}
		if size == 0 || size > left {
			return nil, fmt.Errorf("%w: gkm record outside its byte bound", ErrForwarderCommunityRefused)
		}
		left -= size
	}
	if len(forms) == 0 {
		if !heldForms {
			return nil, nil
		}
		if heldSize > left {
			return nil, fmt.Errorf("%w: the stored GroupForms exceed their byte bound", ErrForwarderCommunityRefused)
		}
		return nil, self.readForms(remaining, left, nil)
	}
	return forwarderCommunityEncodeList(forms, left)
}

// Confirms a record ended exactly at its byte bound, including the sealed reader's final check.
func forwarderCommunityCheckEnd(record io.Reader) error {
	var extra [1]byte
	if n, err := io.ReadFull(record, extra[:]); n != 0 {
		return fmt.Errorf("%w: gkm record exceeds its byte bound", ErrForwarderCommunityRefused)
	} else if err != io.EOF {
		return err
	}
	return nil
}

// Walks the length-prefixed GroupForms. A nil reply counts them without keeping a second page during intake.
func (self *ForwarderCommunity) readForms(maxCount int, maxBytes int64, reply *protocol.GkmFormsReply) error {
	if maxCount <= 0 || maxBytes <= 0 {
		return fmt.Errorf("%w: no room for the stored GroupForms", ErrForwarderCommunityRefused)
	}
	record, err := self.args.Store.Open(forwarderCommunityFormsName)
	if err != nil {
		return err
	}
	defer record.Close()
	limited := &io.LimitedReader{R: record, N: maxBytes}
	reader := bufio.NewReader(limited)
	for count := 0; ; count += 1 {
		size, err := binary.ReadUvarint(reader)
		if err == io.EOF && count != 0 {
			if limited.N == 0 {
				return forwarderCommunityCheckEnd(record)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the stored GroupForms: %w", err)
		}
		if count >= maxCount || size == 0 || size > uint64(limited.N)+uint64(reader.Buffered()) {
			return fmt.Errorf("%w: the stored GroupForms exceed their bounds", ErrForwarderCommunityRefused)
		}
		if reply == nil {
			if _, err := io.CopyN(io.Discard, reader, int64(size)); err != nil {
				return fmt.Errorf("reading a stored GroupForm: %w", err)
			}
			continue
		}
		if size > uint64(^uint(0)>>1) {
			return fmt.Errorf("%w: the stored GroupForm cannot fit in memory", ErrForwarderCommunityRefused)
		}
		data := make([]byte, int(size))
		if _, err := io.ReadFull(reader, data); err != nil {
			return fmt.Errorf("reading a stored GroupForm: %w", err)
		}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(data, signed); err != nil {
			return err
		}
		reply.Forms = append(reply.Forms, signed)
	}
}

// Keeps the ordered forms in one record and each rotation and wrap under its listing.
func (self *ForwarderCommunity) keepGkm(checked []*forwarderCommunityGkm, formsBytes []byte) error {
	if len(formsBytes) != 0 {
		if err := self.records.write(forwarderCommunityFormsName, formsBytes); err != nil {
			return err
		}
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

// Packs length-prefixed items in one allocation after checking the complete record against its limit.
func forwarderCommunityEncodeList(items [][]byte, limit int64) ([]byte, error) {
	left := limit
	for _, item := range items {
		size := int64(len(item))
		prefix := int64(protowire.SizeVarint(uint64(size)))
		if left-size < prefix {
			return nil, fmt.Errorf("%w: the record exceeds its byte bound", ErrForwarderCommunityRefused)
		}
		left -= size + prefix
	}
	if uint64(limit-left) > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("%w: the record cannot fit in memory", ErrForwarderCommunityRefused)
	}
	data := make([]byte, 0, int(limit-left))
	for _, item := range items {
		data = binary.AppendUvarint(data, uint64(len(item)))
		data = append(data, item...)
	}
	return data, nil
}

// The parties of a paired device's statement for this component's sidecar: this side from the anchor, which holds the
// sidecar's id and its identity key's hash, and the peer under the key hash given.
func (self *ForwarderCommunity) pairedParties(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) (*pairedStatementParties, error) {
	pending := self.args.Pending
	sidecarId, err := IdFromBytes(pending.GetSidecarId())
	if err != nil || len(pending.GetIdentityKeySha256()) != bridge.SigningKeyHashSize {
		return nil, fmt.Errorf("%w: the anchor names no sidecar key to check a paired answer for", ErrForwarderCommunityRefused)
	}
	return &pairedStatementParties{
		networkId:       self.args.NetworkId,
		signerId:        peerId,
		signerKeySha256: peerKeySha256,
		peerId:          sidecarId,
		peerKeySha256:   [bridge.SigningKeyHashSize]byte(pending.GetIdentityKeySha256()),
	}, nil
}

// A handed paired snapshot, parsed: each paired device once, and each answer signed under the key it carries, for this
// component's sidecar and pairing with it. Whether this island admits that key's device is the compile's to say, at
// its verified state (pairedPeers).
func (self *ForwarderCommunity) checkPaired(data [][]byte) ([]*ForwarderCommunityPairedFrame, error) {
	if len(data) == 1 && len(data[0]) == 0 {
		return nil, nil
	}
	if self.settings.PairedMaxCount < len(data) {
		return nil, fmt.Errorf("%w: %d paired devices, past %d", ErrForwarderCommunityRefused, len(data), self.settings.PairedMaxCount)
	}
	frames := make([]*ForwarderCommunityPairedFrame, 0, len(data))
	named := map[Id]bool{}
	for _, item := range data {
		frame, err := ParseForwarderCommunityPairedFrame(item)
		if err != nil {
			return nil, err
		}
		if frame.SidecarId == (Id{}) || named[frame.SidecarId] {
			return nil, fmt.Errorf("%w: a paired frame that names no device, or one twice", ErrForwarderCommunityRefused)
		}
		named[frame.SidecarId] = true
		if 0 < len(frame.SignedReach) {
			reach, err := self.carriedReach(frame)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrForwarderCommunityRefused, err)
			}
			ahead := clockOrReal(self.args.Clock).Now().Add(self.settings.PairedIssuedSkew).UnixMilli()
			if self.settings.PairedRouteMaxCount < len(reach.GetRoutes()) || ahead < reach.GetIssuedMs() {
				// that device's own fault, a clock far ahead among them, whose answer would stand over every later one:
				// it reads as a device that did not answer, and the others' answers are taken
				self.log.Warningf("[forward]%s a paired device's answer was passed over: %d routes, issued at %d", self.args.NetworkId, len(reach.GetRoutes()), reach.GetIssuedMs())
				frame.SignedReach = nil
			}
		}
		frames = append(frames, frame)
	}
	return frames, nil
}

// The answer of a frame, checked under the key its Signed carries.
func (self *ForwarderCommunity) carriedReach(frame *ForwarderCommunityPairedFrame) (*bridge.PairedReach, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(frame.SignedReach, signed); err != nil || len(signed.GetPublicKey()) == 0 {
		return nil, fmt.Errorf("%w: it carries no key", ErrPairedStatementRefused)
	}
	parties, err := self.pairedParties(frame.SidecarId, bridge.SigningKeyHash(signed.GetPublicKey()))
	if err != nil {
		return nil, err
	}
	return parties.reach(frame.SignedReach)
}

// The kept paired snapshot's frames, in the order handed. Records of a build that kept answers in the clear hold no
// signed one and read as devices that never answered.
func (self *ForwarderCommunity) readPaired() ([]*ForwarderCommunityPairedFrame, error) {
	data, err := self.records.read(forwarderCommunityPairedName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	frames := []*ForwarderCommunityPairedFrame{}
	for 0 < len(data) {
		size, n := binary.Uvarint(data)
		if n <= 0 || uint64(len(data)-n) < size || self.settings.PairedMaxCount <= len(frames) {
			return nil, fmt.Errorf("%w: the paired record", ErrForwarderCommunityRefused)
		}
		frame, err := ParseForwarderCommunityPairedFrame(data[n : n+int(size)])
		if err != nil {
			return nil, err
		}
		frames = append(frames, frame)
		data = data[n+int(size):]
	}
	return frames, nil
}

// Keeps a checked snapshot in place of the last: a device it does not name is paired no more, one that did not answer
// keeps its last answer, and of two answers of one device the later issued stands, so a page can take none back.
func (self *ForwarderCommunity) keepPaired(frames []*ForwarderCommunityPairedFrame) error {
	kept, err := self.readPaired()
	if err != nil {
		// a record that does not read holds nothing worth keeping: the snapshot handed replaces it
		kept = nil
	}
	last := map[Id]*ForwarderCommunityPairedFrame{}
	for _, frame := range kept {
		last[frame.SidecarId] = frame
	}
	items := make([][]byte, 0, len(frames))
	for _, frame := range frames {
		if held := last[frame.SidecarId]; held != nil && 0 < len(held.SignedReach) {
			if heldReach, err := self.carriedReach(held); err == nil {
				reach, err := self.carriedReach(frame)
				if err != nil || reach.GetIssuedMs() < heldReach.GetIssuedMs() {
					frame = held
				}
			}
		}
		items = append(items, frame.Marshal())
	}
	data, err := forwarderCommunityEncodeList(items, self.settings.PairedMaxByteCount)
	if err != nil {
		return err
	}
	if held, err := self.records.read(forwarderCommunityPairedName); err == nil && bytes.Equal(held, data) {
		return nil
	}
	return self.records.write(forwarderCommunityPairedName, data)
}

// The paired answers the compile reads: whether the feed is on, the devices' signed answers, and the bytes their
// digest is of, nil for none.
func (self *ForwarderCommunity) pairedSnapshot() (bool, []*ForwarderCommunityPairedFrame, []byte, error) {
	if self == nil {
		return false, nil, nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, nil, nil, err
	}
	if self.mode != forwarderCommunityModeOn {
		return false, nil, nil, nil
	}
	kept, err := self.readPaired()
	if errors.Is(err, ErrForwarderCommunityRefused) {
		// a record that does not read names no device: the closed direction, until the role hands the set again
		self.log.Warningf("[forward]%s the paired answers kept were left out: %v", self.args.NetworkId, err)
		return true, nil, nil, nil
	}
	if err != nil {
		return true, nil, nil, err
	}
	frames := slices.DeleteFunc(kept, func(frame *ForwarderCommunityPairedFrame) bool { return len(frame.SignedReach) == 0 })
	var data []byte
	for _, frame := range frames {
		item := frame.compiled()
		data = append(binary.AppendUvarint(data, uint64(len(item))), item...)
	}
	return true, frames, data, nil
}

// What a compile reads of a kept answer: the device, the key that signed and what the answer states but for its time
// of issue, which every run of the role's moves. An answer that states the same again compiles nothing. One that does
// not parse is taken as it is, so another in its place compiles.
func (self *ForwarderCommunityPairedFrame) compiled() []byte {
	signed, reach := &bridge.Signed{}, &bridge.PairedReach{}
	if proto.Unmarshal(self.SignedReach, signed) != nil || proto.Unmarshal(signed.GetBody(), reach) != nil {
		return self.Marshal()
	}
	reach.IssuedMs = 0
	// a VPN component takes no paired device's links, so it reads no forwarding key (pairedPeers)
	reach.ForwardDelegationId, reach.ForwardKeySha256 = nil, nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(reach)
	if err != nil {
		return self.Marshal()
	}
	key := bridge.SigningKeyHash(signed.GetPublicKey())
	return slices.Concat(self.SidecarId.Bytes(), key[:], body)
}

// Hashes the paired input. An empty Community set has a digest so records written before this field recompile once.
func forwarderCommunityPairedDigest(community bool, data []byte) []byte {
	if !community {
		return nil
	}
	digest := sha256.Sum256(data)
	return digest[:]
}

// The digest of the paired answers a compile would read now.
func (self *ForwarderCommunity) pairedDigest() ([]byte, error) {
	community, _, data, err := self.pairedSnapshot()
	return forwarderCommunityPairedDigest(community, data), err
}

// The paired devices' answers that check at state: each signed by the identity key state's row of that device names, for
// this sidecar and for the pairing of the two. One that does not is left out, so its device is routed nowhere. The
// compile then holds the rest to the row's bit 5, the derived block and this island's own routes, as a daemon's are
// (bridge_community_paired.go).
func (self *ForwarderCommunity) pairedPeers(frames []*ForwarderCommunityPairedFrame, state *ConfigState) []*BridgePairedPeer {
	peers := make([]*BridgePairedPeer, 0, len(frames))
	for _, frame := range frames {
		row := state.SidecarRow(frame.SidecarId)
		if row == nil || len(row.GetIdentityKeySha256()) != bridge.SigningKeyHashSize {
			continue
		}
		parties, err := self.pairedParties(frame.SidecarId, [bridge.SigningKeyHashSize]byte(row.GetIdentityKeySha256()))
		if err == nil {
			var reach *bridge.PairedReach
			if reach, err = parties.reach(frame.SignedReach); err == nil {
				peers = append(peers, &BridgePairedPeer{
					SidecarId: frame.SidecarId, Address: reach.GetAddress(), Derivation: int(reach.GetDerivation()), Routes: slices.Clone(reach.GetRoutes()),
				})
			}
		}
		if err != nil {
			self.log.Warningf("[forward]%s a paired device's answer was left out: %v", self.args.NetworkId, err)
		}
	}
	return peers
}

// Selects the verified tier for the VPN compile, with the paired devices' answers that check at state.
func (self *ForwarderCommunity) compileLocal(local *BridgeCompileLocal, state *ConfigState) ([]byte, error) {
	community, frames, data, err := self.pairedSnapshot()
	if err != nil || !community {
		return nil, err
	}
	local.Community = true
	local.PairedPeers = self.pairedPeers(frames, state)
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

// Restores the received offset and declared length of one recorded answer.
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

// Commits an answer's progress after its part has reached the store.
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
	if frame.Begin {
		// A fresh read can ask for a different set of exchanges. None of the
		// earlier read's answers can complete this one.
		if err := self.dropRecording(recording); err != nil {
			return err
		}
	}
	name := forwarderCommunityExchangeName(recording, frame.Key)
	exchange, err := self.readExchange(name)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	if frame.Offset == 0 {
		// Older roles begin with offset zero and no explicit start.
		if err := self.args.Store.Remove(forwarderCommunityRecordingPrefix + recording); err != nil {
			return err
		}
		parts, err := self.names(forwarderCommunityPartPrefix + name + "-")
		if err != nil {
			return err
		}
		for _, part := range parts {
			if err := self.args.Store.Remove(part); err != nil {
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

// Validates all offsets, replacements, bounds and the final exchange count
// against a private copy of the offsets. A later bad frame cannot leave an
// earlier field of the same page installed.
func (self *ForwarderCommunity) checkHeadFrames(frames []*ForwarderCommunityHeadFrame) error {
	if len(frames) == 0 {
		return nil
	}
	recording := forwarderCommunityRecordingName(frames[0].Base)
	exchanges := map[string]*forwarderCommunityExchange{}
	var total int64
	if !frames[0].Begin {
		names, err := self.names(forwarderCommunityExchangePrefix + recording + "-")
		if err != nil {
			return err
		}
		for _, key := range names {
			name := strings.TrimPrefix(key, forwarderCommunityExchangePrefix)
			exchange, err := self.readExchange(name)
			if err != nil {
				return err
			}
			if exchange.total < 0 || self.settings.HeadMaxByteCount-total < exchange.total {
				return fmt.Errorf("%w: an invalid stored answer size", ErrForwarderCommunityRefused)
			}
			exchanges[name] = exchange
			total += exchange.total
		}
	}
	for _, frame := range frames {
		if frame.ExchangeCount != 0 {
			if len(exchanges) != frame.ExchangeCount {
				return fmt.Errorf("%w: a wrong exchange count", ErrForwarderCommunityRefused)
			}
			for _, exchange := range exchanges {
				if exchange.total != exchange.received {
					return fmt.Errorf("%w: an unfinished answer", ErrForwarderCommunityRefused)
				}
			}
			continue
		}
		name := forwarderCommunityExchangeName(recording, frame.Key)
		exchange := exchanges[name]
		if frame.Offset == 0 {
			if exchange != nil {
				total -= exchange.total
			}
			exchange = &forwarderCommunityExchange{total: frame.Total}
			exchanges[name] = exchange
			if len(exchanges) > self.settings.HeadExchangeMaxCount || frame.Total > self.settings.HeadMaxByteCount-total {
				return fmt.Errorf("%w: a head's answers exceed the recording bounds", ErrForwarderCommunityRefused)
			}
			total += frame.Total
		}
		if exchange == nil || exchange.received != frame.Offset || exchange.total != frame.Total {
			return fmt.Errorf("%w: a head answer's bytes out of order", ErrForwarderCommunityRefused)
		}
		exchange.received += int64(len(frame.Data))
	}
	return nil
}

// Keeps a single recording in progress alongside the completed ones.
func (self *ForwarderCommunity) dropStaleRecordings(recording string) error {
	names, err := self.names(forwarderCommunityExchangePrefix)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, name := range names {
		exchange := strings.TrimPrefix(name, forwarderCommunityExchangePrefix)
		other := exchange[:max(0, strings.LastIndex(exchange, "-"))]
		if other == recording || seen[other] {
			continue
		}
		seen[other] = true
		if _, err := self.records.read(forwarderCommunityRecordingPrefix + other); errors.Is(err, ErrSidecarStoreAbsent) {
			if err := self.dropRecording(other); err != nil {
				return err
			}
		} else if err != nil {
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
	if self.rejectedRecording == recording {
		self.rejectedRecording = ""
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
	// A restart during cleanup must ask for the head again.
	if err := self.args.Store.Remove(forwarderCommunityRecordingPrefix + recording); err != nil {
		return err
	}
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
	return nil
}

// Identifies the recording a read starts under so a later failure cannot
// invalidate a newer handoff.
func (self *ForwarderCommunity) replayRevision() uint64 {
	if self == nil {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.recordingRevision
}

// Withdraws only the completion marker. The Forwarder's independently
// verified head cache and its last compiled state are untouched.
func (self *ForwarderCommunity) rejectRecording(base ForwarderCommunityBase, revision uint64) error {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mode != forwarderCommunityModeOn || self.recordingRevision != revision {
		return nil
	}
	self.rejectedRecording = forwarderCommunityRecordingName(base)
	return self.args.Store.Remove(forwarderCommunityRecordingPrefix + self.rejectedRecording)
}

// The whole recording of base's head, false for none: one whose last frame came, of this very chain.
func (self *ForwarderCommunity) recording(base ForwarderCommunityBase) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	recording := forwarderCommunityRecordingName(base)
	if self.mode != forwarderCommunityModeOn || self.rejectedRecording == recording {
		return "", false
	}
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
	if !standing.Community {
		return standing
	}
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.loadWithLock() == nil {
		standing.Community = self.mode == forwarderCommunityModeOn
		standing.Hosted = self.mode == forwarderCommunityModeHosted
	}
	if !standing.Community {
		return standing
	}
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
			if name == forwarderCommunityRecordingPrefix+self.rejectedRecording {
				continue
			}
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
	projection := &forwarderCommunityProjection{community: self, api: api}
	// A forwarding client also fetches admitted public keys by hash. Preserve
	// that optional capability for the normal log verifier on every tier.
	if fetcher, ok := api.(SigningKeyFetcher); ok {
		return struct {
			*forwarderCommunityProjection
			SigningKeyFetcher
		}{forwarderCommunityProjection: projection, SigningKeyFetcher: fetcher}
	}
	return projection
}

// Selects a log source from the forwarding client's own API response.
type forwarderCommunityProjection struct {
	community *ForwarderCommunity
	api       ConfigProjectionReader
}

// api's page where api serves the log; on its local_store marker, or with api out of reach on a network it marked,
// the feed's.
func (self *forwarderCommunityProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection, err := self.api.ReadConfigProjection(ctx, after)
	var apiError *SidecarApiError
	switch {
	case err == nil:
		if err := self.community.setMode(forwarderCommunityModeHosted); err != nil {
			return nil, err
		}
		return projection, nil
	case forwarderCommunityLocalStore(err):
		if err := self.community.setMode(forwarderCommunityModeOn); err != nil {
			return nil, err
		}
		return self.community.read(after)
	case errors.As(err, &apiError):
		if apiError.Status == http.StatusUnauthorized || apiError.Status == http.StatusForbidden {
			return nil, errors.Join(err, self.community.setMode(forwarderCommunityModeRefused))
		}
	case ctx.Err() == nil && self.community.Community():
		var op *net.OpError
		var dns *net.DNSError
		if errors.Is(err, errSidecarApiNoTransport) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.As(err, &op) || errors.As(err, &dns) {
			return self.community.read(after)
		}
	}
	return nil, err
}

// The Forwarder's gkm reader over gkm's (the file's gkm row).
func (self *ForwarderCommunity) Gkm(gkm ForwarderGkm) ForwarderGkm {
	return &forwarderCommunityGkmReader{community: self, gkm: gkm}
}

// Reads the handed key statements while the API marks this network as Community.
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
	settings := self.community.settings
	err := self.community.readForms(settings.GkmMaxCount, settings.GkmMaxByteCount, reply)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return reply, nil
	}
	if err != nil {
		return nil, err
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

// Serializes replays that share the forwarding reader's scratch records.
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
	self.replayLock.Lock()
	defer self.replayLock.Unlock()
	revision := self.community.replayRevision()
	recording, found := self.community.recording(base)
	if !found {
		return nil, fmt.Errorf("%w: the sidecar role has handed no head of the base at %d yet", ErrConfigHeadUnavailable, configVersion)
	}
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
	head, err := reader.ReadConfigHeadAtAnchor(ctx, configVersion, configHeadSha256, anchor)
	if err != nil && ctx.Err() == nil && !errors.Is(err, ErrGkmKeyMissing) {
		return nil, errors.Join(err, self.community.rejectRecording(base, revision))
	}
	return head, err
}

// A recording as the replaying reader's transport: each request answered 200 with the bytes the role's read was
// answered, streamed a record at a time; a request it does not hold fails, as an evs out of reach would.
type forwarderCommunityReplay struct {
	community *ForwarderCommunity
	recording string
}

// Serves a recorded response only when every byte of the exchange is present.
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

// Continues through the ordered parts of one answer until its end.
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

// Releases the current part when a reader stops before the end.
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

var _ ForwarderBatchStore = (*forwarderCommunityPrefixStore)(nil)

// Opens a replay record under the reader's prefix.
func (self *forwarderCommunityPrefixStore) Open(name string) (io.ReadCloser, error) {
	return self.store.Open(self.prefix + name)
}

// Starts an atomic replacement in the replay store.
func (self *forwarderCommunityPrefixStore) Create(name string) (SidecarStoreWriter, error) {
	return self.store.Create(self.prefix + name)
}

// Starts a replacement under the prefix that is durable at the next SyncBatch where the store batches
// (forwarderCreateBatched), as the Forwarder's signing keys are written.
func (self *forwarderCommunityPrefixStore) CreateBatched(name string) (SidecarStoreWriter, error) {
	return forwarderCreateBatched(self.store, self.prefix+name)
}

// The store's sync, which takes every record of it, not only those under the prefix (forwarderSyncBatch).
func (self *forwarderCommunityPrefixStore) SyncBatch() error {
	return forwarderSyncBatch(self.store)
}

// Removes one record of the replay.
func (self *forwarderCommunityPrefixStore) Remove(name string) error {
	return self.store.Remove(self.prefix + name)
}

// Lists records relative to the replay store.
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
