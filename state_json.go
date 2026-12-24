// sidecar.json (§5.9): what an instance records outside any seal. Nothing here is secret: urls, each
// network's ids, the instance id, a machine-id hash and the times of recent wrong passes. Being
// unsealed, it is read as hostile input: anything that does not decode exactly is ErrSidecarStoreFailed,
// and is never taken for a fresh instance (D-CORE-15).

package sidecar

import (
	"bytes"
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
}

// Where the document says what becomes of networkId's stores, -1 for nothing said.
func (self *sidecarStateDocument) leftStoresIndex(networkId Id) int {
	return slices.IndexFunc(self.LeftStores, func(left sidecarLeftStores) bool {
		return left.NetworkId == networkId
	})
}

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
}

// Names the networks whose files may be behind, and the version that says so.
func (self *sidecarStateDocument) setLogged(networkIds []Id) {
	self.LoggedNetworkIds, self.Version = networkIds, stateJsonVersion
	if len(networkIds) != 0 {
		self.Version = stateJsonLoggedVersion
	}
}

// The receipt of a confirmed start over, written before the old device's files move and named after the person whose they
// are. A retained tree is eligible for removal only when the new enrollment commits its own network record.
type sidecarRetainedNetwork struct {
	NetworkId            Id    `json:"network_id"`
	OldSidecarId         Id    `json:"old_sidecar_id"`
	RetainedAtMillis     int64 `json:"retained_at_millis"`
	ReplacementCommitted bool  `json:"replacement_committed,omitempty"`
	// Who confirmed it, and so who may enroll the new device. Older receipts omit it, and nobody finishes those.
	MemberId Id `json:"member_id,omitzero"`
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

// The receipt for networkId, if its retained tree still needs a replacement or cleanup.
func (self *sidecarStateDocument) retainedNetworkIndex(networkId Id) int {
	return slices.IndexFunc(self.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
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
		if record.NetworkId == (Id{}) || record.ClientId == (Id{}) || record.SidecarId == (Id{}) ||
			record.ConnectInstanceId == (Id{}) || networkIdSidecarIds[record.NetworkId] != (Id{}) || !record.validEnrollment() {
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
	retainedNetworkIds := map[Id]bool{}
	for _, retained := range document.RetainedNetworks {
		// beside a record, a receipt with no replacement is the start over of that record's own device, still moving
		sidecarId, recorded := networkIdSidecarIds[retained.NetworkId]
		if retained.NetworkId == (Id{}) || retained.OldSidecarId == (Id{}) || retainedNetworkIds[retained.NetworkId] ||
			(!retained.ReplacementCommitted && recorded && sidecarId != retained.OldSidecarId) {
			return nil, errStateJsonFormat
		}
		retainedNetworkIds[retained.NetworkId] = true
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
