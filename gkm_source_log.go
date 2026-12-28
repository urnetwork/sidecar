//go:build !ios_extension

// What this sidecar last verified of a log it followed before the one it follows now (§7.9's join row; owner decision
// 1259): GkmGroupClientArgs.SourceAuth, by which a carried form's signer is held to the log the keys come from
// (checkCarrier, gkm_log.go).
//
//	where    each folder a follower may have kept that log in: the hosted one, the one of a store a device holds, and
//	         the one of a store it joined. A folder is read and never written, and the log is not followed again
//	how      as a restart reads it (config_client_store.go): every entry's signature and rule is judged again. The
//	         newest base's config head is taken as this sidecar verified it, and never read
//	keys     rows name keys by hash, and the file keeps none. A key comes from the log this sidecar follows now, whose
//	         devices those of the left one are, and counts by its hash
//	newest   no folder may hold a newer pin than the state answered: one from before a removal would speak for the
//	         removed device
//	nothing  for a log that stopped at a refused base or a hold, one that turned on a feature the release that kept it
//	         did not implement, one with a key nothing here has, since what that key signed would read as refused, a
//	         removal among it, and one whose file lacks entries or rows that its pin's state needs, as a phone's does
//	         once they outgrow RetainedEntryByteCount (ConfigClientSettings.RetainFullTail). This sidecar's own forms
//	         alone count then (owner decision 1263). Another fork leaves no mark in the file: what this sidecar
//	         verified before it counts

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A folder holds a newer pin of the log than any state it gives.
	errGkmSourceBehind = errors.New("the log this sidecar left gives no state at its newest pin")
	// A folder holds another log.
	errGkmSourceOther = errors.New("another log than the one asked for")
)

// GkmGroupClientArgs.SourceAuth from the logs this sidecar kept. Each call answers a function of its own, which keeps
// the state it read last. Safe for concurrent use: a second flow waits for the first one's read.
func (self *Sidecar) GkmSourceAuth() func(genesisSha256 []byte) GkmAuthView {
	source := &gkmSourceLog{sidecar: self}
	return func(genesisSha256 []byte) GkmAuthView {
		// never a typed nil, which the caller would take for a state
		if state := source.state(genesisSha256); state != nil {
			return state
		}
		return nil
	}
}

// The state read last of a left log, which a merge's repos ask for one after the other. It holds while the folders'
// files are the ones it was read from: a client that closes can still save once.
type gkmSourceLog struct {
	sidecar *Sidecar

	stateLock sync.Mutex
	genesis   [sha256.Size]byte
	files     [sha256.Size]byte
	kept      *ConfigState
}

// The newest state of the log this sidecar verified, nil for none.
func (self *gkmSourceLog) state(genesisSha256 []byte) *ConfigState {
	networkId := self.sidecar.knownNetworkId()
	if networkId == nil || len(genesisSha256) != sha256.Size {
		return nil
	}
	genesis := [sha256.Size]byte(genesisSha256)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, err := self.read(*networkId, genesis)
	if err != nil {
		self.sidecar.log.Warningf("[gkm]%s the log %x this sidecar left: %v", networkId, genesis[:8], err)
		return nil
	}
	return state
}

// The state kept, or the one the folders give now. The caller holds stateLock.
func (self *gkmSourceLog) read(networkId Id, genesis [sha256.Size]byte) (*ConfigState, error) {
	folders, err := self.sidecar.gkmSourceFolders(genesis)
	if err != nil {
		return nil, err
	}
	// before the read, so a file replaced during it is read again
	files, err := gkmSourceFilesSha256(folders)
	if err != nil {
		return nil, err
	}
	if self.kept != nil && self.genesis == genesis && self.files == files {
		return self.kept, nil
	}
	self.kept = nil
	state, err := self.sidecar.readGkmSourceFolders(folders, networkId, genesis)
	if err != nil {
		return nil, err
	}
	self.genesis, self.files, self.kept = genesis, files, state
	return state, nil
}

// Each authlog/ directory a follower keeps the log of genesis in, SidecarConfigFollower.startClient's.
func (self *Sidecar) gkmSourceFolders(genesis [sha256.Size]byte) ([]SidecarStore, error) {
	folders := []SidecarStore{}
	for _, directory := range []string{
		sidecarAuthlogDirectoryFor(StorageModeHosted, genesis),
		sidecarAuthlogDirectoryFor(StorageModeIsland, genesis),
		sidecarAuthlogDirectoryFor(StorageModeNetwork, genesis),
		fmt.Sprintf("%s-joined-%x", sidecarAuthlogDirectoryName, genesis),
	} {
		folder, err := self.LocalStore().Directory(directory, sidecarAuthlogClass)
		if err != nil {
			return nil, err
		}
		folders = append(folders, folder)
	}
	return folders, nil
}

// SHA-256 over what the folders' files hold, an absent one told from an empty one.
func gkmSourceFilesSha256(folders []SidecarStore) ([sha256.Size]byte, error) {
	files := sha256.New()
	for _, folder := range folders {
		reader, err := folder.Open(configClientFileName)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			files.Write([]byte{0})
			continue
		}
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		file := sha256.New()
		_, err = io.Copy(file, reader)
		reader.Close()
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		files.Write(file.Sum([]byte{1}))
	}
	return [sha256.Size]byte(files.Sum(nil)), nil
}

// The newest state among the log's folders, nil where none holds the log. An error where one of them can't be judged,
// or names a newer pin than any state that restores.
func (self *Sidecar) readGkmSourceFolders(folders []SidecarStore, networkId Id, genesis [sha256.Size]byte) (*ConfigState, error) {
	var newest *ConfigState
	var newestN uint64
	held := false
	for _, folder := range folders {
		state, n, err := self.readGkmSourceFolder(folder, networkId, genesis)
		if errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, errGkmSourceOther) {
			continue
		}
		if err != nil {
			return nil, err
		}
		held, newestN = true, max(newestN, n)
		if state != nil && (newest == nil || newest.n < state.n) {
			newest = state
		}
	}
	if held && (newest == nil || newest.n < newestN) {
		return nil, fmt.Errorf("%w, %d", errGkmSourceBehind, newestN)
	}
	return newest, nil
}

// One folder's log: the pin its file names, and the state there, nil where the file does not give it. What the read
// stages goes to the store's scratch files, never the folder. ErrSidecarStoreAbsent for a folder with no file, and
// errGkmSourceOther for one of another log.
func (self *Sidecar) readGkmSourceFolder(folder SidecarStore, networkId Id, genesis [sha256.Size]byte) (*ConfigState, uint64, error) {
	reader, err := folder.Open(configClientFileName)
	if err != nil {
		return nil, 0, err
	}
	defer reader.Close()
	stored := &configClientStoredLog{localConfigProjection: newLocalConfigProjection(folder, configClientDocumentMaxByteCount)}
	defer stored.close()
	document, err := stored.readDocument(reader)
	if err != nil {
		return nil, 0, err
	}
	signedGenesis, err := stored.valueBytes(stored.genesis)
	if err != nil {
		return nil, 0, err
	}
	if sha256.Sum256(signedGenesis) != genesis {
		return nil, 0, errGkmSourceOther
	}
	pin := document.Pin
	if document.Version != configClientDocumentVersion || document.NetworkId != networkId || pin == nil {
		return nil, 0, errConfigClientDocument
	}
	if document.RefusedBase != nil || document.Held != nil {
		// who was removed past the stop is not in the state before it
		return nil, pin.N, nil
	}
	signed, err := configParseGenesis(signedGenesis)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errConfigClientDocument, err)
	}
	settings := *DefaultConfigLogSettings()
	if follower := self.ConfigFollower(); follower != nil {
		settings = *follower.logSettings()
	}
	keys := &gkmSourceKeys{sidecar: self}
	settings.SigningKeys = newConfigSigningKeyStoreOn(nil, nil, keys)
	// a full reader reads each base's head. The newest one's is judged below, by what the file says of it
	log := newConfigLog(&settings, signed, genesis, signedGenesis)
	log.rowsOnly = true
	fromGenesis, err := restoreGkmSourceLog(log, stored)
	if errors.Is(err, ErrConfigRowsUnavailable) {
		return nil, pin.N, nil
	}
	if err != nil {
		return nil, 0, err
	}
	state := log.State()
	if keys.missed.Load() || log.Fork() != nil || state.n != pin.N || !bytes.Equal(state.chain[:], pin.Chain) ||
		state.AuthFeatures()&^AuthFeature(document.AuthFeatures) != 0 {
		return nil, pin.N, nil
	}
	if base := state.base; base == nil && !fromGenesis || base != nil && !document.confirmsHead(base) {
		return nil, pin.N, nil
	}
	return state, pin.N, nil
}

// Applies what the file keeps to log, from its newest base or, for a file that starts at the log's first entry, from
// there, and tells which. ErrConfigRowsUnavailable where it lacks the rows of a base it has to read.
func restoreGkmSourceLog(log *ConfigLog, stored *configClientStoredLog) (fromGenesis bool, err error) {
	count := int(stored.entries.size / configProjectionSpanByteCount)
	if count == 0 {
		return true, nil
	}
	first, _, err := stored.entryAt(0)
	if err != nil {
		return false, err
	}
	if first.GetN() == 1 {
		return true, stored.replayFromGenesis(log, count)
	}
	rows := configRetainedRowsSource{next: gkmSourceRows{stored: stored}, privateRestart: true}
	return false, log.restoreEntries(count, stored.entryAt, rows, nil)
}

// Whether this sidecar verified the config head base names, at that base, by what a restart asks of such a record
// (restoreFromStore). A device that joins keeps a log whose heads it could not open yet, and names none.
func (self *configClientDocument) confirmsHead(base *configBase) bool {
	return slices.ContainsFunc(self.VerifiedHeads, func(head *configClientHeadRecord) bool {
		return head != nil && head.ConfigVersion == base.header.GetConfigVersion() &&
			bytes.Equal(head.ConfigHeadSha256, base.header.GetConfigHeadSha256()) &&
			bytes.Equal(head.BaseChain, base.chain[:]) && head.RecordsKnown &&
			len(head.PolicySha256) == sha256.Size && len(head.BridgeAdminSha256) == sha256.Size
	})
}

// The rows a left log's file keeps. It checks no head: a rows-only log asks for none.
type gkmSourceRows struct {
	ConfigNoRowsSource
	stored *configClientStoredLog
}

// ErrConfigRowsUnavailable for rows the file does not keep.
func (self gkmSourceRows) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	return self.stored.Rows(networkId, rowsSha256)
}

// The keys a left log's rows name, from the state of the log this sidecar follows now and where that one looks
// (ConfigState.signingKey), each held to its hash.
type gkmSourceKeys struct {
	sidecar *Sidecar
	// one was asked for that nothing here has
	missed atomic.Bool
}

// ErrSigningKeyUnknown for a key the followed log does not find either.
func (self *gkmSourceKeys) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	if state, err := self.sidecar.configState(); err == nil {
		if publicKey := state.signingKey(keyHash[:]); publicKey != nil {
			return publicKey, nil
		}
	}
	self.missed.Store(true)
	return nil, ErrSigningKeyUnknown
}
