//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The member's enclave settings of the cloud wizard's world: the real store (sidecar.EnclaveSettingsStore) over a vault
// kept in memory beside the device, as CloudWorldStacks keeps the stack records. The device is the member's one writer.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vault's directory of enclave settings.
const cloudWorldEnclaveDirectory = "enclaves"

// The store on a new vault that writerId of networkId's memberId writes.
func newCloudWorldEnclaveFiles(networkId sidecar.Id, writerId sidecar.Id, memberId sidecar.Id) (*sidecar.EnclaveSettingsStore, error) {
	vault := &cloudWorldVault{networkId: networkId, writerId: writerId, memberId: memberId, vaultId: sidecar.NewId(), versions: map[string][][]byte{}}
	return sidecar.NewEnclaveSettingsStore(&sidecar.EnclaveSettingsStoreArgs{
		Self:      func() (sidecar.Id, error) { return writerId, nil },
		Authority: func() (sidecar.MemberHarnessConfigAuthority, error) { return vault, nil },
		Vault: func(repoId sidecar.Id) sidecar.MemberHarnessConfigVault {
			if repoId != vault.vaultId {
				return nil
			}
			return vault
		},
	})
}

// One member's vault and the judgments over it: each path's versions oldest first, nil for a removal, every one the
// device's.
type cloudWorldVault struct {
	networkId sidecar.Id
	writerId  sidecar.Id
	memberId  sidecar.Id
	vaultId   sidecar.Id

	stateLock sync.Mutex
	versions  map[string][][]byte
	head      uint64
}

// See MemberHarnessConfigAuthority.
func (self *cloudWorldVault) Member(sidecarId sidecar.Id) (sidecar.Id, bool) {
	return self.memberId, sidecarId == self.writerId
}

// See MemberHarnessConfigAuthority.
func (self *cloudWorldVault) Vault(memberId sidecar.Id) (sidecar.Id, bool) {
	return self.vaultId, memberId == self.memberId
}

// See MemberHarnessConfigAuthority.
func (self *cloudWorldVault) ConfigWriter(sidecarId sidecar.Id, memberId sidecar.Id) bool {
	return sidecarId == self.writerId && memberId == self.memberId
}

// See MemberHarnessConfigAuthority: no device of this world is ever removed.
func (self *cloudWorldVault) FormerConfigWriter(sidecarId sidecar.Id, memberId sidecar.Id, authPosition uint64) bool {
	return false
}

// See MemberHarnessConfigAuthority: no device of this world is ever removed.
func (self *cloudWorldVault) Removed(sidecarId sidecar.Id) bool {
	return false
}

// See MemberHarnessConfigAuthority.
func (self *cloudWorldVault) ApprovalCapable(sidecarId sidecar.Id) bool {
	return sidecarId == self.writerId
}

// See MemberHarnessConfigAuthority: this world's member confirmed each of their devices.
func (self *cloudWorldVault) Unconsented(sidecarId sidecar.Id, memberId sidecar.Id) bool {
	return false
}

// See MemberHarnessConfigAuthority: the world's device is no browser.
func (self *cloudWorldVault) Browser(sidecarId sidecar.Id) bool {
	return false
}

// See MemberHarnessConfigAuthority: this world's member registered no key.
func (self *cloudWorldVault) PresenceKey(keyId []byte, sidecarId sidecar.Id, memberId sidecar.Id, at time.Time) *bridge.KeyRow {
	return nil
}

// See MemberHarnessConfigAuthority.
func (self *cloudWorldVault) NetworkId() sidecar.Id {
	return self.networkId
}

// The path's versions, newest first.
func (self *cloudWorldVault) History(ctx context.Context, args *sidecar.EvsReadArgs) (*sidecar.EvsHistory, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := self.versions[args.Path]
	if len(versions) == 0 {
		return nil, sidecar.ErrEvsPathAbsent
	}
	history := &sidecar.EvsHistory{Path: args.Path, HeadVersion: self.head, Whole: true}
	for i, data := range slices.Backward(versions) {
		history.Versions = append(history.Versions, &sidecar.EvsHistoryVersion{
			Version: uint64(i + 1), SignerSidecarId: self.writerId, Removed: data == nil,
		})
	}
	return history, nil
}

// One version's bytes.
func (self *cloudWorldVault) ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error) {
	data := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		versions := self.versions[args.Path]
		if args.Version == 0 || uint64(len(versions)) < args.Version {
			return nil
		}
		return versions[args.Version-1]
	}()
	if data == nil {
		return nil, sidecar.ErrEvsPathAbsent
	}
	if _, err := out.Write(data); err != nil {
		return nil, err
	}
	return &sidecar.EvsFileInfo{Path: args.Path, Version: args.Version, SignerSidecarId: self.writerId, Size: uint64(len(data))}, nil
}

// One write on the version its base names.
func (self *cloudWorldVault) WritePaths(ctx context.Context, args *sidecar.EvsWritePathsArgs) (*sidecar.EvsWritePathsResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(args.Writes) != 1 || args.Writes[0].IfBaseVersion == nil {
		return nil, errors.New("expected one write of an enclave's settings on its base version")
	}
	write := args.Writes[0]
	var data []byte
	if !write.Remove {
		data = make([]byte, write.Content.Size())
		if _, err := io.ReadFull(io.NewSectionReader(write.Content, 0, int64(len(data))), data); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if *write.IfBaseVersion != uint64(len(self.versions[write.Path])) {
		return nil, sidecar.ErrEvsPathMoved
	}
	self.versions[write.Path] = append(self.versions[write.Path], bytes.Clone(data))
	self.head += 1
	return &sidecar.EvsWritePathsResult{Version: self.head, PathVersions: []uint64{uint64(len(self.versions[write.Path]))}}, nil
}

// The settings directory at the newest version.
func (self *cloudWorldVault) List(ctx context.Context, args *sidecar.EvsReadArgs) (*sidecar.EvsListing, error) {
	if args.Path != cloudWorldEnclaveDirectory {
		return nil, sidecar.ErrEvsPathAbsent
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	listing := &sidecar.EvsListing{HeadVersion: self.head}
	for path, versions := range self.versions {
		if versions[len(versions)-1] == nil {
			continue
		}
		listing.Entries = append(listing.Entries, &sidecar.EvsListEntry{
			Name: []byte(strings.TrimPrefix(path, cloudWorldEnclaveDirectory+"/")), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
		})
	}
	return listing, nil
}
