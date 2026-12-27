// sidecar.json (§5.9): what an instance records outside any seal. Nothing here is secret: urls, each
// network's ids, the instance id, a machine-id hash and the times of recent wrong passes. Being
// unsealed, it is read as hostile input: anything that does not decode exactly is ErrSidecarStoreFailed,
// and is never taken for a fresh instance (D-CORE-15).

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

// The sidecar.json format versions: the first, and the one a version that knows no network log refuses, which stands
// while LoggedNetworkIds names any.
const (
	stateJsonVersion       = 1
	stateJsonLoggedVersion = 2
)

// The machine-id hash's domain. The instance id salts it, so two instances on one machine do not
// correlate.
const stateMachineIdDomain = "urnetwork-sidecar-v1/local/machine-id"

var errStateJsonFormat = fmt.Errorf("%w: sidecar.json does not decode", ErrSidecarStoreFailed)

// One network this instance is enrolled in. Recording it is the last step of an enrollment
// (CORE-M1-09), and it is what makes a lost key an alarm and not a first run (D-CORE-15).
type SidecarNetworkRecord struct {
	NetworkId Id `json:"network_id"`
	ClientId  Id `json:"client_id"`
	SidecarId Id `json:"sidecar_id"`
	// connect's InstanceId, kept so a restart keeps the resident (§5.9). Never the instance id
	// above it, which stays on this device.
	ConnectInstanceId Id `json:"connect_instance_id"`
	// The client is a child of a device client, an sdk host's or a pairing's, so a confirmed rejection
	// of it reads as parent_lost (plan-CORE-parent-lost-signal).
	Child bool `json:"child,omitempty"`
	// The device client that minted this child, when the host supplied it. Older records omit it.
	ParentClientId Id `json:"parent_client_id,omitzero"`
	// The binding generation committed with ClientId. Older records name it only in the keychain.
	Generation int64 `json:"generation,omitempty"`
	// This network's recorded client belongs to the previous machine. Only a replacement bind clears it.
	ReplaceRequired bool `json:"replace_required,omitempty"`
	// Whose sidecar this is: the member its client token names, for while the keychain that seals the token does not
	// open. A team is one network of several people. Older records omit it, and one whose token names nobody.
	MemberId Id `json:"member_id,omitzero"`
	// The place under store/ of the storage this device holds of the network (storePlaceName): the device that started it
	// there, because the network's first place holds an old device's (owner decision 1245). Zero for the first place.
	StorePlaceId Id `json:"store_place_id,omitzero"`
	// The name the server gave the network with this device's newest token, in the clear: whoever is asked whether to erase
	// a state that nobody opens any more has to see which networks it is of. Records of earlier builds omit it.
	NetworkName string `json:"network_name,omitempty"`
}

// Whether every id of an enrollment is set, and its data reads as one.
func (self SidecarNetworkRecord) valid() bool {
	return self.NetworkId != (Id{}) && self.ClientId != (Id{}) && self.SidecarId != (Id{}) &&
		self.ConnectInstanceId != (Id{}) && self.validEnrollment()
}

// Zero generation and an absent parent are the encodings of older records.
func (self SidecarNetworkRecord) validEnrollment() bool {
	return 0 <= self.Generation && (self.Child || self.ParentClientId == (Id{}))
}

// The service urls an instance was set up against.
type sidecarStateUrls struct {
	ApiUrl      string `json:"api_url,omitempty"`
	PlatformUrl string `json:"platform_url,omitempty"`
	AuthUrl     string `json:"auth_url,omitempty"`
	EvsUrl      string `json:"evs_url,omitempty"`
	GkmUrl      string `json:"gkm_url,omitempty"`
	SocketsUrl  string `json:"sockets_url,omitempty"`
	DnsUrl      string `json:"dns_url,omitempty"`
}

// The urls settings names.
func stateUrlsFromSettings(settings *SidecarSettings) sidecarStateUrls {
	return sidecarStateUrls{
		ApiUrl:      settings.ApiUrl,
		PlatformUrl: settings.PlatformUrl,
		AuthUrl:     settings.AuthUrl,
		EvsUrl:      settings.EvsUrl,
		GkmUrl:      settings.GkmUrl,
		SocketsUrl:  settings.SocketsUrl,
		DnsUrl:      settings.DnsUrl,
	}
}

// sidecar.json's content.
type sidecarStateDocument struct {
	Version int `json:"version"`
	// Drawn once, and never sent anywhere. Names this instance's key store items and salts the
	// machine-id hash.
	InstanceId Id `json:"instance_id"`
	// Empty on a host with no machine id, where a copy cannot be told.
	MachineIdHash  string                 `json:"machine_id_hash,omitempty"`
	Urls           sidecarStateUrls       `json:"urls"`
	NetworkRecords []SidecarNetworkRecord `json:"networks"`
	// When each recent wrong pass came, in unix milliseconds, oldest first (§5.4's limit).
	PassAttemptMillis []int64 `json:"pass_attempt_millis,omitempty"`
	// Sealed network trees held apart from live keychains after the person confirmed a loss.
	RetainedNetworks []sidecarRetainedNetwork `json:"retained_networks,omitempty"`
	// Every U up to this generation was lost and the person gave it up, so a file that names one reads as its network's
	// loss (keys_lost.go). Zero while none is.
	LostUnlockGeneration uint64 `json:"lost_unlock_generation,omitempty"`
	// The networks whose files may be behind their logs or their documents' changes (state_document.go).
	LoggedNetworkIds []Id `json:"logged_network_ids,omitempty"`
	// The networks of deleted accounts, and those signed out of, that this instance is erasing, none of them in
	// NetworkRecords (identity_erase.go).
	ErasingNetworks []sidecarErasingNetwork `json:"erasing_networks,omitempty"`
	// Stores of a network this instance is out of that don't go with its erase (identity_left_storage.go).
	LeftStores []sidecarLeftStores `json:"left_stores,omitempty"`
}

// The stores of a network this instance signed out of: kept, or still going.
type sidecarLeftStores struct {
	NetworkId Id   `json:"network_id"`
	Kept      bool `json:"kept,omitempty"`
	// They are on a file system of the host's own, not under the instance's directory.
	Elsewhere    bool  `json:"elsewhere,omitempty"`
	LeftAtMillis int64 `json:"left_at_millis"`
	// The devices this instance was in the network, whose keys went with the sign-out, and the place of the last one's
	// storage: what the next device here goes by when it looks whether it can go on in it (storage_place.go).
	SidecarIds   []Id `json:"sidecar_ids,omitempty"`
	StorePlaceId Id   `json:"store_place_id,omitzero"`
	// as in the record that went
	NetworkName string `json:"network_name,omitempty"`
}

// Where the document says what becomes of networkId's stores, -1 for nothing said.
func (self *sidecarStateDocument) leftStoresIndex(networkId Id) int {
	return slices.IndexFunc(self.LeftStores, func(left sidecarLeftStores) bool {
		return left.NetworkId == networkId
	})
}

// Forgets the stores that were left for the network.
func (self *sidecarStateDocument) dropLeftStores(networkId Id) {
	self.LeftStores = slices.DeleteFunc(self.LeftStores, func(left sidecarLeftStores) bool {
		return left.NetworkId == networkId
	})
}

// A network being erased, and the device this instance was in it, which its record no longer says. An enrollment cut off
// before it was recorded was no device.
type sidecarErasingNetwork struct {
	NetworkId Id `json:"network_id"`
	SidecarId Id `json:"sidecar_id,omitzero"`
	// as in the record that went
	NetworkName string `json:"network_name,omitempty"`
}

// Names the networks whose files may be behind, and the version that says so.
func (self *sidecarStateDocument) setLogged(networkIds []Id) {
	self.LoggedNetworkIds, self.Version = networkIds, stateJsonVersion
	if len(networkIds) != 0 {
		self.Version = stateJsonLoggedVersion
	}
}

// Where the trees of old devices are kept, beside the live ones.
const startOverTreeName = "retained-net"

// The receipt of a device whose files are kept beside the live ones, written before they move and named after the person
// whose they are. A network has one for each start over that still stands, oldest first, and only the newest may wait for
// its new device. Another kind is of a device whose keys are not lost, set aside as its person went back to an older one
// (SetAside). The tree stays until the network's log shows the device in place admitted, where the two share a storage or
// have none (goesWithAdmission), until the person goes back to it (identity_start_over_back.go), or removes it
// (identity_start_over_kept.go).
type sidecarRetainedNetwork struct {
	NetworkId            Id    `json:"network_id"`
	OldSidecarId         Id    `json:"old_sidecar_id"`
	RetainedAtMillis     int64 `json:"retained_at_millis"`
	ReplacementCommitted bool  `json:"replacement_committed,omitempty"`
	// Who confirmed it, and so who may enroll the new device. Older receipts omit it, and nobody finishes those.
	MemberId Id `json:"member_id,omitzero"`
	// The record the start over took out, which taking it back puts in again. Older receipts omit it, and the opened
	// keychain says it then.
	Record SidecarNetworkRecord `json:"record,omitzero"`
	// The person took this start over back, and the tree is on its way to its live place. Wrap is its keychain.wrap under
	// the U in use, sealed as in its own file. From here no key is needed to finish.
	Returning bool   `json:"returning,omitempty"`
	Wrap      []byte `json:"wrap,omitempty"`
	// The device had its keys as its person went back to an older one, so nothing but that person's act takes them.
	SetAside bool `json:"set_aside,omitempty"`
	// SetAside's files are still in the live tree, or on their way out of it, for the device that is Returning.
	Leaving bool `json:"leaving,omitempty"`
	// Its person had it removed. Its files go, then its storage, then this.
	Removing bool `json:"removing,omitempty"`
}

// The retained path depends only on the network and old device ids. Store always addresses the live tree.
func (self sidecarRetainedNetwork) path() string {
	return startOverTreeName + "/" + self.NetworkId.String() + "/" + self.OldSidecarId.String()
}

// Whether the receipt reads as one this format writes, apart from the others.
func (self sidecarRetainedNetwork) valid() bool {
	if self.NetworkId == (Id{}) || self.OldSidecarId == (Id{}) || self.Returning != (len(self.Wrap) != 0) ||
		self.Returning && self.Removing || self.Leaving && !self.SetAside {
		return false
	}
	if self.SetAside && (!self.ReplacementCommitted || !self.Record.valid()) {
		return false
	}
	if self.Record == (SidecarNetworkRecord{}) {
		return true
	}
	return self.Record.valid() && self.Record.NetworkId == self.NetworkId && self.Record.SidecarId == self.OldSidecarId
}

// Whether its files are at path and stay there: nothing brings them there or away.
func (self sidecarRetainedNetwork) rests() bool {
	return !self.Returning && !self.Leaving && !self.Removing
}

// Whether what is kept goes once the network's log shows the device of record, the one in place, admitted: only what a
// lost device left that had no storage of its own. A storage beside that device's stays with its keys until the person
// decides (owner decision 1245), and so does a device they set aside.
func (self sidecarRetainedNetwork) goesWithAdmission(record SidecarNetworkRecord) bool {
	return self.NetworkId == record.NetworkId && self.OldSidecarId != record.SidecarId && self.rests() && !self.SetAside &&
		self.Record.StorePlaceId == record.StorePlaceId
}

// A copy sharing nothing a later edit changes.
func (self *sidecarStateDocument) clone() *sidecarStateDocument {
	clone := *self
	clone.NetworkRecords = slices.Clone(self.NetworkRecords)
	clone.PassAttemptMillis = slices.Clone(self.PassAttemptMillis)
	clone.RetainedNetworks = slices.Clone(self.RetainedNetworks)
	clone.LoggedNetworkIds = slices.Clone(self.LoggedNetworkIds)
	clone.ErasingNetworks = slices.Clone(self.ErasingNetworks)
	clone.LeftStores = slices.Clone(self.LeftStores)
	return &clone
}

// Whether networkId waits for its new device: a confirmed start over moved the old one's files aside, then dropped its
// record. While that record stands the files may still be in the live tree, which nothing may clear.
func (self *sidecarStateDocument) awaitsNewDevice(networkId Id) bool {
	i := self.retainedNetworkIndex(networkId)
	return i >= 0 && !self.RetainedNetworks[i].ReplacementCommitted && !self.recordsNetwork(networkId)
}

// The newest receipt for networkId, -1 for none.
func (self *sidecarStateDocument) retainedNetworkIndex(networkId Id) int {
	for i := len(self.RetainedNetworks) - 1; 0 <= i; i -= 1 {
		if self.RetainedNetworks[i].NetworkId == networkId {
			return i
		}
	}
	return -1
}

// The receipt of networkId's oldSidecarId, -1 for none.
func (self *sidecarStateDocument) retainedDeviceIndex(networkId Id, oldSidecarId Id) int {
	return slices.IndexFunc(self.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == networkId && retained.OldSidecarId == oldSidecarId
	})
}

// The old devices that networkId's start overs keep here, oldest first.
func (self *sidecarStateDocument) retainedDeviceIds(networkId Id) []Id {
	oldSidecarIds := []Id{}
	for _, retained := range self.RetainedNetworks {
		if retained.NetworkId == networkId {
			oldSidecarIds = append(oldSidecarIds, retained.OldSidecarId)
		}
	}
	return oldSidecarIds
}

// The devices that start overs of networkId replaced, oldest first, without those their person only set aside.
func (self *sidecarStateDocument) lostDevices(networkId Id) []sidecarRetainedNetwork {
	return slices.DeleteFunc(slices.Clone(self.RetainedNetworks), func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId != networkId || retained.SetAside
	})
}

// Whether a device that its person set aside in networkId has its storage at placeId's place.
func (self *sidecarStateDocument) setsAsideAt(networkId Id, placeId Id) bool {
	return slices.ContainsFunc(self.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == networkId && retained.SetAside && retained.Record.StorePlaceId == placeId
	})
}

// The record of the device in place in networkId.
func (self *sidecarStateDocument) networkRecord(networkId Id) (SidecarNetworkRecord, bool) {
	i := slices.IndexFunc(self.NetworkRecords, func(record SidecarNetworkRecord) bool { return record.NetworkId == networkId })
	if i < 0 {
		return SidecarNetworkRecord{}, false
	}
	return self.NetworkRecords[i], true
}

// The name networkId was given, by the newest that says one: its device's here, an old device's, or what a sign-out or an
// erase left. Empty where none does.
func (self *sidecarStateDocument) networkName(networkId Id) string {
	names := []string{}
	add := func(id Id, name string) {
		if id == networkId {
			names = append(names, name)
		}
	}
	for _, record := range self.NetworkRecords {
		add(record.NetworkId, record.NetworkName)
	}
	for _, left := range self.LeftStores {
		add(left.NetworkId, left.NetworkName)
	}
	for _, retained := range slices.Backward(self.RetainedNetworks) {
		add(retained.NetworkId, retained.Record.NetworkName)
	}
	for _, erasing := range self.ErasingNetworks {
		add(erasing.NetworkId, erasing.NetworkName)
	}
	return sidecarNetworkLine(cmp.Or(names...))
}

// The places under store/ that networkId's devices here have (storePlaceName), the device in place's first and then the old
// ones' that start overs keep, newest first, each place once.
func (self *sidecarStateDocument) storePlaceIds(networkId Id) []Id {
	placeIds := []Id{}
	add := func(placeId Id) {
		if !slices.Contains(placeIds, placeId) {
			placeIds = append(placeIds, placeId)
		}
	}
	for _, record := range self.NetworkRecords {
		if record.NetworkId == networkId {
			add(record.StorePlaceId)
		}
	}
	for _, retained := range slices.Backward(self.RetainedNetworks) {
		if retained.NetworkId == networkId {
			// a receipt without its record is from before a storage had another place than the first
			add(retained.Record.StorePlaceId)
		}
	}
	return placeIds
}

// The places in networkId that devices here have now, which no removal of what a sign-out left takes. None where this
// instance is out of the network.
func (self *sidecarStateDocument) storePlaceIdsInUse(networkId Id) []Id {
	if !self.recordsNetwork(networkId) {
		return nil
	}
	return self.storePlaceIds(networkId)
}

// Whether what a sign-out left of networkId, by the note on it, is nobody's here: this instance is out of the network, or
// its device there started a storage of its own beside it. Before the store of a new device opened, it may be that one's.
func (self *sidecarStateDocument) leavesStoresAlone(networkId Id) bool {
	for _, record := range self.NetworkRecords {
		if record.NetworkId == networkId {
			i := self.leftStoresIndex(networkId)
			return 0 <= i && record.StorePlaceId != self.LeftStores[i].StorePlaceId
		}
	}
	return 0 <= self.leftStoresIndex(networkId)
}

// Takes out every receipt of networkId.
func (self *sidecarStateDocument) dropRetained(networkId Id) {
	self.RetainedNetworks = slices.DeleteFunc(self.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == networkId
	})
}

// Whether networkId is marked for erasing.
func (self *sidecarStateDocument) erasesNetwork(networkId Id) bool {
	return slices.ContainsFunc(self.ErasingNetworks, func(erasing sidecarErasingNetwork) bool {
		return erasing.NetworkId == networkId
	})
}

// Whether a sidecar_id is recorded for networkId.
func (self *sidecarStateDocument) recordsNetwork(networkId Id) bool {
	return slices.ContainsFunc(self.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == networkId
	})
}

// The file's bytes.
func (self *sidecarStateDocument) encode() ([]byte, error) {
	encoded, err := json.MarshalIndent(self, "", "\t")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// Exactly one document of a version above, with every id set and no network listed twice, or
// ErrSidecarStoreFailed. The error never repeats the file.
func decodeStateDocument(encoded []byte) (*sidecarStateDocument, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	document := &sidecarStateDocument{}
	if err := decoder.Decode(document); err != nil {
		return nil, errStateJsonFormat
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errStateJsonFormat
	}
	version := stateJsonVersion
	if len(document.LoggedNetworkIds) != 0 {
		version = stateJsonLoggedVersion
	}
	if document.Version != version || document.InstanceId == (Id{}) {
		return nil, errStateJsonFormat
	}
	loggedNetworkIds := map[Id]bool{}
	for _, networkId := range document.LoggedNetworkIds {
		if networkId == (Id{}) || loggedNetworkIds[networkId] {
			return nil, errStateJsonFormat
		}
		loggedNetworkIds[networkId] = true
	}
	networkIdSidecarIds := map[Id]Id{}
	for _, record := range document.NetworkRecords {
		if !record.valid() || networkIdSidecarIds[record.NetworkId] != (Id{}) {
			return nil, errStateJsonFormat
		}
		networkIdSidecarIds[record.NetworkId] = record.SidecarId
	}
	erasingNetworkIds := map[Id]bool{}
	for _, erasing := range document.ErasingNetworks {
		if erasing.NetworkId == (Id{}) || erasingNetworkIds[erasing.NetworkId] || networkIdSidecarIds[erasing.NetworkId] != (Id{}) {
			return nil, errStateJsonFormat
		}
		erasingNetworkIds[erasing.NetworkId] = true
	}
	leftNetworkIds := map[Id]bool{}
	for _, left := range document.LeftStores {
		if left.NetworkId == (Id{}) || leftNetworkIds[left.NetworkId] {
			return nil, errStateJsonFormat
		}
		leftNetworkIds[left.NetworkId] = true
	}
	for i, retained := range document.RetainedNetworks {
		if !retained.valid() || document.retainedDeviceIndex(retained.NetworkId, retained.OldSidecarId) != i {
			return nil, errStateJsonFormat
		}
		sidecarId, recorded := networkIdSidecarIds[retained.NetworkId]
		newest := document.retainedNetworkIndex(retained.NetworkId) == i
		reads := false
		switch {
		case retained.Returning:
			// its own record stands again
			reads = !retained.ReplacementCommitted && sidecarId == retained.OldSidecarId
		case retained.ReplacementCommitted:
			reads = sidecarId != retained.OldSidecarId
		default:
			// the newest waits for its new device, or beside its own device's record is still moving
			reads = newest && (!recorded || sidecarId == retained.OldSidecarId)
		}
		if retained.Leaving && !slices.ContainsFunc(document.RetainedNetworks, func(other sidecarRetainedNetwork) bool {
			return other.NetworkId == retained.NetworkId && other.Returning
		}) {
			// it makes room for another device's files, and for nothing else
			reads = false
		}
		if !reads {
			return nil, errStateJsonFormat
		}
	}
	return document, nil
}

// The hash sidecar.json keeps of machineId, which is empty with no machine id to hash.
func stateMachineIdHash(instanceId Id, machineId []byte) string {
	if len(machineId) == 0 {
		return ""
	}
	hash := sha256.New()
	hash.Write([]byte(stateMachineIdDomain))
	hash.Write(instanceId[:])
	hash.Write(machineId)
	return hex.EncodeToString(hash.Sum(nil))
}
