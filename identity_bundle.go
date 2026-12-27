//go:build !ios_extension

// A pre-approved auth key's bundle on the device it admits (§5.6's `ur connect` row, §7.8, §7.9's scoped row; C-03):
//
//	anchor     the bundle's Genesis hash and head are the device's anchor from the start, checked before anything is
//	           sent; the log must chain to that Genesis and reach that head before anything is signed
//	log        once the new client is bound, its own token reads the network's log on api's pre-admission route, and
//	           the device verifies it as a keyless reader does (NewConfigLogRowsOnly, RestoreConfigLogRowsOnly)
//	sign       the bundle's Delegation as that log holds it: live, before its not_after and with exactly the bundle's
//	           tags; the Delegation's key signs this device's own SidecarAdmit (newDelegationSidecarAdmit), which the
//	           verified log then judges by its own rules (ConfigLog.Check). The signing seed is erased whatever happens
//	keep       the anchor, the Delegation's reader seed, the one seed a device keeps, and the signed admission, as a
//	           pending statement, are written with the enrollment, before sidecar.json commits it
//	post       only then does the admission go to POST /network/config/delta on the new client's token; while the log has
//	           not answered, the running device posts the same bytes again (repostBundleAdmission)
//
// So a refusal before the commit keeps nothing and removes the client, although its caller is gone; a crash before the
// commit leaves no admission on the log, and what it left in the keychain goes with the next enrollment
// (clearKilledEnrollment); and one after it leaves the signed bytes, which the next generation posts again
// (identity_pending.go). A definite refusal of the posted admission leaves an enrolled device that is not admitted, which
// a person may still admit (ErrSidecarBundleRefused).
//
// On Community api holds no log: the admission is signed on the log of the store the device joins, by its join
// (storage_join_bundle.go), and until then, for SidecarBundleSettings.StoreTimeout at most, the signing seed is held in memory
// alone.
//
// A re-enrollment keeps the device's identity and so its admission: its bundle signs nothing and is erased.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's log refused the admission a pre-approved auth key signed: the device is enrolled and not admitted, and
// a person may still admit it.
var ErrSidecarBundleRefused = errors.New("the network refused the auth key's admission: this device is enrolled, and waits for a person to admit it")

// Lets a generation's start post a bundle's kept admission again.
func init() {
	repostBundleAdmission = (*Sidecar).repostAdmission
}

// The bundle's settings, each value the default's where it is not positive.
func (self *Sidecar) bundleSettings() *SidecarBundleSettings {
	settings := DefaultSidecarBundleSettings()
	given := self.settings.Bundle
	if given == nil {
		return settings
	}
	if 0 < given.AskTimeout {
		settings.AskTimeout = given.AskTimeout
	}
	if 0 < given.LogPageCount {
		settings.LogPageCount = given.LogPageCount
	}
	if 0 < given.LogTimeout {
		settings.LogTimeout = given.LogTimeout
	}
	if 0 < given.PostTimeout {
		settings.PostTimeout = given.PostTimeout
	}
	if 0 < given.RetryInterval {
		settings.RetryInterval = given.RetryInterval
	}
	if 0 < given.RetryMaxInterval {
		settings.RetryMaxInterval = given.RetryMaxInterval
	}
	if 0 < given.AbandonTimeout {
		settings.AbandonTimeout = given.AbandonTimeout
	}
	if 0 < given.StoreTimeout {
		settings.StoreTimeout = given.StoreTimeout
	}
	return settings
}

// One device's admission by a bundle, before it is signed.
type sidecarBundleAdmission struct {
	networkId Id
	identity  *SidecarIdentity
	bundle    *AuthKeyBundle
	anchor    *SidecarAnchor
	// the client an ephemeral key minted, whose admission is marked as it is
	ephemeral bool
}

// Zeroes the bundle's seeds.
func (self *sidecarBundleAdmission) erase() {
	self.bundle.Erase()
}

// A join holds the admission for the store it finds, on the legs that join one: false where this leg or this device
// joins none. The join erases it (storage_join_bundle.go).
var holdStoreBundleAdmission func(self *Sidecar, admission *sidecarBundleAdmission) bool

// The bundle a credential carries, in its key or beside it, nil for none. ErrSidecarEnrollBundle for both at once and
// for a bundle whose parts are not of their sizes, which formatAuthKey never writes.
func sidecarBundleOfCredential(credential *SidecarEnrollCredential, authKey *AuthKey) (*AuthKeyBundle, error) {
	bundle := authKey.Bundle()
	if credential.Bundle != nil {
		if bundle != nil {
			return nil, fmt.Errorf("%w: the key carries one of its own", ErrSidecarEnrollBundle)
		}
		bundle = credential.Bundle
	}
	if bundle == nil {
		return nil, nil
	}
	if credential.Anchor != nil {
		return nil, fmt.Errorf("%w: an invite's anchor beside it", ErrSidecarEnrollBundle)
	}
	if len(bundle.DelegationId) != authKeyDelegationIdByteCount || len(bundle.DelegationSigningSeed) != authKeySeedByteCount ||
		len(bundle.DelegationReaderSeed) != authKeySeedByteCount || len(bundle.TagIds) == 0 {
		return nil, fmt.Errorf("%w: it is not whole", ErrSidecarEnrollBundle)
	}
	return bundle, nil
}

// The network's log as api serves a client not admitted yet, verified as a keyless reader verifies it: it names
// networkId, chains to anchor's Genesis and holds anchor's head. ErrSidecarAnchorMismatch for any other, and the
// reader's own error where it answers none.
func readBundleLog(ctx context.Context, reader interface {
	ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error)
}, settings *ConfigLogSettings, networkId Id, anchor *SidecarAnchor, pageCount int) (*ConfigLog, error) {
	var log *ConfigLog
	for range pageCount {
		after := uint64(0)
		if log != nil {
			after = log.Pin().GetVersion()
		}
		page, err := reader.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		rows := map[[sha256.Size]byte][]byte{}
		for _, rowsBytes := range page.Rows {
			rows[sha256.Sum256(rowsBytes)] = rowsBytes
		}
		source := ConfigRowsOnlySource(func(_ Id, rowsSha256 []byte) ([]byte, error) {
			if len(rowsSha256) == sha256.Size {
				if rowsBytes, ok := rows[[sha256.Size]byte(rowsSha256)]; ok {
					return rowsBytes, nil
				}
			}
			return nil, ErrConfigHeadUnavailable
		})
		if log != nil {
			if _, err := log.ApplyRun(page.Entries, source); err != nil {
				return nil, err
			}
		} else if log, err = startBundleLog(page, source, rows, settings, networkId, anchor); err != nil {
			return nil, err
		}
		if !page.More {
			if err := checkBundleLog(log, networkId, anchor); err != nil {
				return nil, err
			}
			return log, nil
		}
		if len(page.Entries) == 0 {
			return nil, fmt.Errorf("%w: the log answered an empty page with more to come", ErrSidecarApiReply)
		}
	}
	return nil, fmt.Errorf("%w: the network's log is longer than %d pages", ErrSidecarEnrollBundle, pageCount)
}

// The log at its first page: from entry 1, or from the newest base of the page past api's retention point. Its Genesis
// is checked against the anchor before any entry is read.
func startBundleLog(page *ConfigProjection, source ConfigRowsOnlySource, rows map[[sha256.Size]byte][]byte, settings *ConfigLogSettings,
	networkId Id, anchor *SidecarAnchor) (*ConfigLog, error) {
	genesisChain := bridge.GenesisChain(page.SignedGenesis)
	if len(page.SignedGenesis) == 0 || !bytes.Equal(genesisChain[:], anchor.GenesisSha256) {
		return nil, fmt.Errorf("%w: another genesis", ErrSidecarAnchorMismatch)
	}
	first, err := configProjectionFirst(page)
	if err != nil {
		return nil, err
	}
	if 1 < first {
		return restoreConfigLogRowsOnly(settings, &ConfigRetained{SignedGenesis: page.SignedGenesis, Entries: page.Entries, Rows: rows}, source, nil, &networkId)
	}
	log, err := NewConfigLogRowsOnly(settings, page.SignedGenesis)
	if err != nil {
		return nil, err
	}
	if log.networkId != networkId {
		return nil, fmt.Errorf("%w: another network's genesis", ErrSidecarAnchorMismatch)
	}
	if _, err := log.ApplyRun(page.Entries, source); err != nil {
		return nil, err
	}
	return log, nil
}

// Whether a verified log is networkId's and the one anchor names: its Genesis, no lower than its head, and on its chain
// there while the log still holds that position.
func checkBundleLog(log *ConfigLog, networkId Id, anchor *SidecarAnchor) error {
	state := log.State()
	if log.networkId != networkId {
		return fmt.Errorf("%w: another network's genesis", ErrSidecarAnchorMismatch)
	}
	if err := anchor.Check(state.genesisChain[:], state.Pin()); err != nil {
		return err
	}
	if err := log.checkFloor(anchor.Head); err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarAnchorMismatch, err)
	}
	return nil
}

// Signs the device's admission with its bundle's Delegation on log, which it verified, and answers it as a pending
// statement: ErrSidecarAnchorMismatch for a log that is not the anchor's, ErrSidecarDelegationAdmit where the log holds
// no such Delegation, holds other tags for it, or refuses the admission by its own rules. The signing seed is erased
// whatever the outcome.
func (self *Sidecar) signBundleAdmission(admission *sidecarBundleAdmission, log *ConfigLog) (*sidecarPendingStatement, error) {
	bundle := admission.bundle
	defer clear(bundle.DelegationSigningSeed)
	if err := checkBundleLog(log, admission.networkId, admission.anchor); err != nil {
		return nil, err
	}
	state := log.State()
	delegation := state.Delegation(bundle.DelegationId)
	if delegation == nil {
		return nil, fmt.Errorf("%w: the network's log holds no such Delegation", ErrSidecarDelegationAdmit)
	}
	timeMs := max(state.timeMs, self.statementTime().UnixMilli())
	if err := configDelegationSigns(delegation, timeMs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarDelegationAdmit, err)
	}
	if !sameBundleTags(bundle.TagIds, delegation.GetTagAtoms()) {
		return nil, fmt.Errorf("%w: the key's tags are not its Delegation's", ErrSidecarDelegationAdmit)
	}
	notAfterMs := self.statementNotAfterMs()
	signed, err := newDelegationSidecarAdmit(&sidecarDelegationAdmitArgs{
		networkId:           admission.networkId,
		identity:            admission.identity,
		bundle:              bundle,
		delegation:          delegation,
		at:                  state.Pin(),
		ephemeral:           admission.ephemeral,
		statementNotAfterMs: notAfterMs,
		random:              rand.Reader,
	})
	if err != nil {
		return nil, err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if verdict := log.Check(signedBytes, timeMs); !verdict.Accepted() {
		return nil, fmt.Errorf("%w: %w", ErrSidecarDelegationAdmit, verdict.Refusal)
	}
	return &sidecarPendingStatement{signed: signedBytes, notAfterMs: notAfterMs}, nil
}

// Whether two lists name the same tags, in any order, each once.
func sameBundleTags(tagIds [][]byte, others [][]byte) bool {
	if len(tagIds) != len(others) {
		return false
	}
	named := map[string]bool{}
	for _, tagId := range tagIds {
		named[string(tagId)] = true
	}
	if len(named) != len(tagIds) {
		return false
	}
	for _, tagId := range others {
		if !named[string(tagId)] {
			return false
		}
		delete(named, string(tagId))
	}
	return true
}

// Signs the enrolling device's admission on the log its new client reads from api: nil with no error on Community, whose
// log api does not hold.
func (self *Sidecar) signEnrollingAdmission(ctx context.Context, enrollApi *SidecarApi, admission *sidecarBundleAdmission) (*sidecarPendingStatement, error) {
	settings := self.bundleSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.LogTimeout)
	defer cancel()
	reader := &bundleLogReader{sidecar: self, api: enrollApi, settings: settings}
	log, err := readBundleLog(ctx, reader, self.bundleLogSettings(enrollApi), admission.networkId, admission.anchor, settings.LogPageCount)
	if sidecarLogIsLocal(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return self.signBundleAdmission(admission, log)
}

// Reads the log for an enrollment, asking again for a page api did not answer: the key's use is spent by now, so one
// dropped connection must not end the enrollment.
type bundleLogReader struct {
	sidecar  *Sidecar
	api      *SidecarApi
	settings *SidecarBundleSettings
}

// Asks api again, at growing intervals, while it does not answer; any answer, a refusal too, is passed on.
func (self *bundleLogReader) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	for wait := self.settings.RetryInterval; ; wait = min(2*wait, self.settings.RetryMaxInterval) {
		page, err := self.api.ReadConfigProjection(ctx, after)
		if err == nil || !bundleReadUnanswered(err) {
			return page, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-self.sidecar.ctx.Done():
			return nil, err
		case <-self.sidecar.clock.After(wait):
		}
		if ctx.Err() != nil {
			return nil, err
		}
	}
}

// Whether err is a read api did not answer, and may the next time: no reply, a limiter's 429 or a 5xx.
func bundleReadUnanswered(err error) bool {
	apiErr := &SidecarApiError{}
	if errors.As(err, &apiErr) {
		return apiErr.Status == http.StatusTooManyRequests || http.StatusInternalServerError <= apiErr.Status
	}
	return !errors.Is(err, ErrSidecarApiReply) && !errors.Is(err, ErrSidecarApiArgs) && !errors.Is(err, ErrSidecarApiNoToken)
}

// The settings the log is verified under: this device's follower's, else the defaults, with the keys its rows name by
// their hash read from api on the new client's token, each held to that hash.
func (self *Sidecar) bundleLogSettings(enrollApi *SidecarApi) *ConfigLogSettings {
	settings := DefaultConfigLogSettings()
	if follower := self.ConfigFollower(); follower != nil {
		settings = follower.logSettings()
	}
	copied := *settings
	copied.Log = self.log
	copied.SigningKeys = newConfigSigningKeyStoreOn(nil, nil, enrollApi)
	return &copied
}

// Whether err is api's answer that a local store holds the network's log.
func sidecarLogIsLocal(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && apiErr.localStore()
}

// Keeps what a bundle leaves on the device it admits, in the core's namespace: the Delegation's reader seed, then the
// signed admission as a pending statement, which nothing posts before it is kept.
func keepBundleAdmission(secrets SidecarSecrets, bundle *AuthKeyBundle, pending *sidecarPendingStatement) error {
	if err := keepDelegationReaderKey(secrets, bundle); err != nil {
		return err
	}
	if pending == nil {
		return nil
	}
	return pending.keep(secrets)
}

// Posts an admission the enrollment has kept, on the new client's token, and drops its record once the log holds it.
// ErrSidecarBundleRefused, the record dropped, where the log refuses it. A lost answer or an api away is tried again for
// PostTimeout, and then left to the running generation, which posts the same bytes (repostBundleAdmission): no error.
func (self *Sidecar) postEnrolledAdmission(ctx context.Context, enrollApi *SidecarApi, secrets SidecarSecrets, pending *sidecarPendingStatement) error {
	settings := self.bundleSettings()
	id, err := pending.id()
	if err != nil {
		return err
	}
	// real time, so a post that hangs ends too
	ctx, cancel := context.WithTimeout(ctx, settings.PostTimeout)
	defer cancel()
	deadline := self.clock.Now().Add(settings.PostTimeout)
	self.noteAuthKeyRefused(false)
	for wait := settings.RetryInterval; ; wait = min(2*wait, settings.RetryMaxInterval) {
		testHookBarrier("identity.post.before", id)
		_, err := enrollApi.PostConfigDelta(ctx, pending.signed)
		testHookBarrier("identity.post.after", id)
		if err == nil {
			return secrets.Delete(sidecarPendingStatementPrefix + id)
		}
		if bundleAdmissionRefused(err) {
			if dropErr := secrets.Delete(sidecarPendingStatementPrefix + id); dropErr != nil {
				return dropErr
			}
			self.noteAuthKeyRefused(true)
			return fmt.Errorf("%w: %w", ErrSidecarBundleRefused, err)
		}
		if sidecarLogIsLocal(err) || !self.clock.Now().Add(wait).Before(deadline) {
			self.log.Infof("[identity]the auth key's admission stays pending: %s", err)
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-self.ctx.Done():
			return nil
		case <-self.clock.After(wait):
		}
	}
}

// Keeps, for as long as this process runs, whether the auth key's admission was refused, and tells whoever shows where the
// device stands: it waits for a person then, and the page says why.
func (self *Sidecar) noteAuthKeyRefused(refused bool) {
	if self.authKeyRefused.Swap(refused) != refused {
		self.tellWaiting()
	}
}

// Posts the admission this device's bundle signed until its log answers it, on a generation's token and for as long as the
// generation runs: api may be away for longer than the enrollment waits and than the generation's one repost at its start,
// and nobody else would post it before a restart. It ends once the record is gone, landed, refused or past its not_after,
// and does nothing about one that waits for the device's store, which the join posts there (storage_join_bundle.go).
func (self *Sidecar) repostAdmission(ctx context.Context) {
	settings := self.bundleSettings()
	for wait := settings.RetryInterval; ; wait = min(2*wait, settings.RetryMaxInterval) {
		pending := self.pendingBundleAdmission()
		if pending == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(wait):
		}
		if ctx.Err() != nil {
			return
		}
		standing, err := self.pendingStands(pending)
		if err == nil && standing {
			_, err = self.postPendingInOrder(ctx, pending)
		}
		if errors.Is(err, ErrSidecarActRefused) {
			self.tellWaiting()
		}
		if err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
			self.log.Infof("[identity]the auth key's admission stays pending: %s", err)
		}
	}
}

// The kept admission this device signed by its auth key and has not landed, nil for none.
func (self *Sidecar) pendingBundleAdmission() *sidecarPendingStatement {
	identity := self.currentIdentity()
	if identity == nil {
		return nil
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil
	}
	for _, pending := range pendings {
		if ownBundleAdmission(pending, identity) {
			return pending
		}
	}
	return nil
}

// The reader key of the Delegation that admitted this device, from the seed its bundle left in the keychain (§10.5's d
// wraps): ErrGkmKeyMissing for a device no pre-approved key admitted.
func (self *Sidecar) delegationPrivateKey() (hpke.PrivateKey, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrGkmKeyMissing
	}
	seed, err := secrets.Get(sidecarDelegationReaderKeyRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrGkmKeyMissing
	}
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return LoadGkmDelegationKey(seed)
}
