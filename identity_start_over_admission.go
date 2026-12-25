//go:build !ios_extension && !js && !sidecar_http

// What a person is told before they start over (QD-1764): what is lost here, and who lets the new device in
// afterwards. A lost device holds no key and no token of its own, so this reads two things only: what lies unsealed in
// the state directory, and the network's log at api, with the token of the app's own device client.
//
// The answer chooses what the person is asked, and "nobody" keeps them from starting over at all, so it names someone,
// or nobody, only from a log that was read whole: every entry from the Genesis on, each one's signature and rule judged
// here, up to the tip api named, with this device in it. Everything short of that is unknown: entries that api no
// longer keeps, a chain that breaks, an entry or a statement of a kind this version doesn't know, a log from before
// this device was let in. The log this device kept itself (authlog/) is sealed under the lost key, so its pin can't stand
// in for the entries api dropped. Whoever admits the new device is judged again by every verifier.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log longer than this in pages is not read whole.
const startOverLogMaxPageCount = 256

// api answered, with a log that can't be judged whole.
var errStartOverLogNotWhole = errors.New("the network's log could not be read whole")

// What the lost keys of this Sidecar's network left here.
type SidecarLostKeys struct {
	// This device's file holds a copy that a recovery code opens.
	RecoveryCopy bool
	// The pass that the person had set opens them.
	PassOpens bool
	// Other networks here that wait for their own act too.
	OtherNetworkCount int
	// A pass that the lost key had still opens them.
	OtherPass bool
	// The device the network's record names, which a start over leaves to be revoked.
	SidecarId Id
	// How long until a recovery code may be tried again; zero for now.
	NextTryIn time.Duration
}

// What is lost here, false where nothing of this Sidecar's network is. It reads the key store and the unsealed files,
// and writes nothing.
func (self *Sidecar) LostKeys() (*SidecarLostKeys, bool) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil || self.isClosed() {
		return nil, false
	}
	return self.instance.lostKeys(*networkId)
}

// What is known of a network whose keys are lost here, and false when they aren't.
func (self *SidecarInstance) lostKeys(networkId Id) (*SidecarLostKeys, bool) {
	passNetworkIds := self.PassOpensLostNetworks()
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return nil, false
	}
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool { return record.NetworkId == networkId })
	if index < 0 || !self.networkLostWithLock(networkId) {
		return nil, false
	}
	lost := &SidecarLostKeys{
		PassOpens: slices.Contains(passNetworkIds, networkId), SidecarId: document.NetworkRecords[index].SidecarId, NextTryIn: self.PassAttemptWait(),
	}
	if wrap, err := self.readKeychainWrap(networkId); err == nil {
		lost.RecoveryCopy = len(wrap.recovery) != 0
	}
	for _, record := range document.NetworkRecords {
		if record.NetworkId != networkId && self.networkLostWithLock(record.NetworkId) {
			lost.OtherNetworkCount += 1
		}
	}
	if 0 < lost.OtherNetworkCount {
		lost.OtherPass = self.lostPassWithLock()
	}
	return lost, true
}

// Opens the lost keys of this Sidecar's network by the pass they had, whether or not another network's loss was mended
// here before. ErrSidecarPassRefused for another pass, which counts as a try.
func (self *Sidecar) UnlockLostKeysWithPass(passphrase []byte) error {
	if self.instance == nil || self.isClosed() {
		return ErrSidecarClosed
	}
	if self.instance.state.Value() == SidecarInstanceLost {
		return self.Unlock(passphrase)
	}
	return self.UnlockLostNetworks(passphrase)
}

// How long until a pass or a recovery code may be tried again, zero for now.
func (self *Sidecar) KeyTryWait() time.Duration {
	if self.instance == nil {
		return 0
	}
	return self.instance.PassAttemptWait()
}

// Whether a recorded network reads as lost, by the state the instance settled in.
func (self *SidecarInstance) networkLostWithLock(networkId Id) bool {
	switch self.state.Value() {
	case SidecarInstanceLost:
		return true
	case SidecarInstanceOpen:
	default:
		return false
	}
	opened, _, err := self.readNetworkKeychainWithLock(networkId)
	if err == nil {
		opened.close()
	}
	return errors.Is(err, ErrSidecarKeystoreLost)
}

// Whether a pass is kept that a lost U had: in unlock.wrap until that U is given up, and beside it afterwards.
func (self *SidecarInstance) lostPassWithLock() bool {
	if self.state.Value() == SidecarInstanceLost {
		wrap, err := self.readUnlockWrap()
		return err == nil && wrap != nil && wrap.pass != nil
	}
	kept, err := self.lostUnlockWrapsWithLock()
	return err == nil && slices.ContainsFunc(kept, func(wrap *unlockWrap) bool { return wrap.pass != nil })
}

// Who lets memberId's new device in once this Sidecar's network has started over, by the network's log as api answers
// it to byJwt, the token of the app's own device client in signedInId. An error is api not reached, or not able to
// answer: nothing is known then, not even that the new device could be set up.
func (self *Sidecar) StartOverAdmission(ctx context.Context, signedInId Id, byJwt string, memberId Id) (*SidecarStartOverAdmission, error) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil || self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if signedInId != *networkId {
		return nil, ErrSidecarOtherMember
	}
	document := self.instance.currentDocument()
	if document == nil {
		return nil, ErrSidecarStoreFailed
	}
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool { return record.NetworkId == *networkId })
	if index < 0 {
		return nil, ErrSidecarStartOverNothingLost
	}
	reader, err := self.appProjectionReader(byJwt)
	if err != nil {
		return nil, err
	}
	state, err := readConfigStateWhole(ctx, reader, *networkId)
	apiErr := &SidecarApiError{}
	switch {
	case err == nil:
		return startOverAdmissionAt(state, memberId, document.NetworkRecords[index].SidecarId, self.statementTime()), nil
	case errors.Is(err, errStartOverLogNotWhole):
	case !errors.As(err, &apiErr):
		return nil, err
	case apiErr.Status == http.StatusConflict && apiErr.Code == AclGateApiLocalStoreCode:
		if self.holdsStoreDirectory(*networkId) {
			return &SidecarStartOverAdmission{By: SidecarAdmitterItself}, nil
		}
	case apiErr.Status == http.StatusUnauthorized, apiErr.Status == http.StatusTooManyRequests, http.StatusInternalServerError <= apiErr.Status:
		return nil, err
	}
	return &SidecarStartOverAdmission{By: SidecarAdmitterUnknown}, nil
}

// Whether the network's store lies on this device.
func (self *Sidecar) holdsStoreDirectory(networkId Id) bool {
	stateDirectory := self.storageStateDirectory()
	if stateDirectory == "" {
		return false
	}
	info, err := os.Stat(EnclaveDataDiskStoreDirectory(stateDirectory, networkId))
	return err == nil && info.IsDir()
}

// A reader of the log under the app's own token, apart from this Sidecar's client, which has none.
func (self *Sidecar) appProjectionReader(byJwt string) (ConfigProjectionReader, error) {
	current := self.sidecarApi
	if current == nil || byJwt == "" {
		return nil, ErrSidecarClosed
	}
	api, err := newSidecarApi(self.settings, current.transport, current.now)
	if err != nil {
		return nil, err
	}
	api.SetByJwt(byJwt)
	return api, nil
}

// The newest state of a network's log, every entry from the Genesis on judged here; errStartOverLogNotWhole for a log
// that isn't there whole, and else the reader's error.
func readConfigStateWhole(ctx context.Context, reader ConfigProjectionReader, networkId Id) (*ConfigState, error) {
	var log *ConfigLog
	for range startOverLogMaxPageCount {
		after := uint64(0)
		if log != nil {
			after = log.Pin().GetVersion()
		}
		page, err := reader.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		if log == nil {
			log, err = NewConfigLogRowsOnly(DefaultConfigLogSettings(), page.SignedGenesis)
			if err != nil || log.networkId != networkId {
				return nil, errStartOverLogNotWhole
			}
		}
		rows := map[[sha256.Size]byte][]byte{}
		for _, value := range page.Rows {
			rows[sha256.Sum256(value)] = value
		}
		// a run that starts past the next entry, as where api dropped the first ones, is an error
		verdicts, err := log.ApplyRun(page.Entries, ConfigRowsOnlySource(func(_ Id, digest []byte) ([]byte, error) {
			if len(digest) == sha256.Size && rows[[sha256.Size]byte(digest)] != nil {
				return rows[[sha256.Size]byte(digest)], nil
			}
			return nil, ErrConfigRowsUnavailable
		}))
		if err != nil || slices.ContainsFunc(verdicts, configVerdictUnknown) {
			return nil, errStartOverLogNotWhole
		}
		if page.More {
			if len(verdicts) == 0 {
				return nil, errStartOverLogNotWhole
			}
			continue
		}
		pin := log.Pin()
		if page.Tip == nil || page.Tip.GetVersion() != pin.GetVersion() || !bytes.Equal(page.Tip.GetChain(), pin.GetChain()) {
			return nil, errStartOverLogNotWhole
		}
		return log.State(), nil
	}
	return nil, errStartOverLogNotWhole
}

// Whether a statement was refused because this version doesn't know its type: a later one may have taken it.
func configVerdictUnknown(verdict ConfigVerdict) bool {
	return verdict.Kind == bridge.AuthEntryKindStatement && verdict.SignedType == 0 && !verdict.Accepted()
}
