//go:build !ios_extension && !sidecar_http

// The Delegations by which the person's Go apps sign for themselves (DESIGN-COMPUTE.md §58.6; CO-200, CO-201), as the
// device that runs them keeps them. The log's side is config_go_app.go.
//
//	one for   one exact file on one device, made at its first need of the network and kept from start to start, so a start
//	          and a stop change no repo's key. Its go_app stands for the file's hash, salted: the network can't tell which
//	          file it is, and the person's devices can (goAppWriter)
//	rights    a RepoGrant to its tag for each repo that the file may use, with its end. The log knows whole repos; the
//	          folders in them are held on this device (goAppHeldRepo)
//	keys      its two seeds lie in this device's keychain. No other device, the vault or the Go app ever has them
//	ends      when the person takes back what it stands on, when the file isn't the Go app's any more, and with this device.
//	          Its keys are gone at once, and the log hears of it as soon as this device reaches it. Less than before is a
//	          new Delegation as well: the old one's rights end with it

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// under the network's keychain
	goAppSecretsNamespace = "go-apps"
	goAppSecretPrefix     = "delegation/"
	// in the person's vault: whose tag is whose
	goAppVaultWriterDirectory = goAppVaultDirectory + "/writers"

	goAppDelegationLifetime = 30 * 24 * time.Hour
	// one that ends sooner than this isn't begun on any more
	goAppDelegationRest = time.Hour
)

// One file's Delegation, as this device's keychain holds it.
type goAppDelegation struct {
	AppKey string `json:"app"`
	Sha256 string `json:"sha256"`
	Id     []byte `json:"id"`
	TagId  Id     `json:"tag_id"`
	// empty once it is to end
	SigningSeed []byte `json:"signing_seed,omitempty"`
	ReaderSeed  []byte `json:"reader_seed,omitempty"`
	EndMillis   int64  `json:"end"`
}

// Which Go app a tag stands for, for all the person's devices.
type goAppWriter struct {
	AppKey   string `json:"app"`
	Name     string `json:"name"`
	Sha256   string `json:"sha256"`
	DeviceId Id     `json:"device_id"`
	Salt     []byte `json:"salt"`
}

// The Delegation.go_app of a file.
func (self *goAppWriter) goApp() []byte {
	sum := sha256.Sum256(append(slices.Clone(self.Salt), self.Sha256...))
	return sum[:goAppDelegationIdByteCount]
}

// Where the vault has the writer of an app's tag.
func goAppWriterPath(tagId Id) string {
	return goAppVaultWriterDirectory + "/" + tagId.String()
}

// The Go app that memberId's tag stands for, nil where the vault knows none.
func loadGoAppWriter(ctx context.Context, store goAppStore, memberId Id, tagId Id) (*goAppWriter, error) {
	writer := &goAppWriter{}
	version, err := loadGoAppFile(ctx, store, goAppWriterPath(tagId), writer)
	if err != nil || version == "" || GoAppTagAtom(memberId, writer.goApp()) != tagId {
		return nil, err
	}
	return writer, nil
}

// This device's Delegations for Go apps. Safe for concurrent use.
type goAppDelegations struct {
	sidecar *Sidecar
	store   goAppStore

	// one of them is looked at or changed at a time
	lock sync.Mutex
}

// The log as this device verified it last, and its client.
func (self *goAppDelegations) log() (*ConfigClient, *ConfigState, *SidecarIdentity, error) {
	identity := self.sidecar.currentIdentity()
	follower := self.sidecar.ConfigFollower()
	if identity == nil || follower == nil || follower.Client() == nil {
		return nil, nil, nil, errGoAppNoNetwork
	}
	client := follower.Client()
	if client == nil {
		return nil, nil, nil, errGoAppNoNetwork
	}
	state := client.VerifiedState()
	if state == nil {
		return nil, nil, nil, errGoAppNoNetwork
	}
	return client, state, identity, nil
}

// The keychain's part for them.
func (self *goAppDelegations) secrets(networkId Id) SidecarSecrets {
	return self.sidecar.instance.secrets(networkId, goAppSecretsNamespace)
}

// Reads one, nil for none.
func loadGoAppDelegation(secrets SidecarSecrets, sha256 string) (*goAppDelegation, error) {
	data, err := secrets.Get(goAppSecretPrefix + sha256)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	held := &goAppDelegation{}
	if err := json.Unmarshal(data, held); err != nil {
		return nil, fmt.Errorf("%w: a Go app's Delegation", ErrSidecarStoreFailed)
	}
	return held, nil
}

// Keeps it, over what was kept for the same file.
func (self *goAppDelegation) save(secrets SidecarSecrets) error {
	data, err := json.Marshal(self)
	if err != nil {
		return err
	}
	defer clear(data)
	return secrets.Put(goAppSecretPrefix+self.Sha256, data)
}

// Zeroes the seeds in memory.
func (self *goAppDelegation) erase() {
	clear(self.SigningSeed)
	clear(self.ReaderSeed)
	self.SigningSeed, self.ReaderSeed = nil, nil
}

// Whether a run of appKey may still begin on it: it was made for that Go app and not for another one built of the same
// bytes, it stands in the log, signed by this device, for a while yet, and its tag may do nothing that access doesn't say.
func (self *goAppDelegation) stands(state *ConfigState, deviceId Id, appKey string, access map[Id]bool, now time.Time) bool {
	row := state.Delegation(self.Id)
	if self.AppKey != appKey || len(self.SigningSeed) == 0 || len(self.ReaderSeed) == 0 || row == nil || row.GetEndedAt() != 0 || row.GetKeyDroppedAt() != 0 ||
		row.GetMaxAdmits() <= row.GetAdmissions() || row.GetNotAfter() <= now.Add(goAppDelegationRest).UnixMilli() {
		return false
	}
	if signerId, _, tagId, ok := state.goAppDelegation(row); !ok || signerId != deviceId || tagId != self.TagId {
		return false
	}
	acl, err := state.Acl()
	return err == nil && !goAppAccessBeyond(acl.goAppGrants(self.TagId, now), access)
}

// Whether granted says more than access.
func goAppAccessBeyond(granted map[Id]bool, access map[Id]bool) bool {
	for repoId, write := range granted {
		if mayWrite, ok := access[repoId]; !ok || write && !mayWrite {
			return true
		}
	}
	return false
}

// The Delegation that a run of the file signs under, made where there is none that stands, with a grant for each repo in
// its access that this device may give one in. Its seeds are the caller's to erase.
func (self *goAppDelegations) ensure(ctx context.Context, args *goAppJoinArgs) (ensured *goAppDelegation, returnErr error) {
	if err := recordLockContext(ctx, &self.lock); err != nil {
		return nil, err
	}
	defer self.lock.Unlock()
	client, state, identity, err := self.log()
	if err != nil {
		return nil, err
	}
	if !state.GoAppsOn() {
		return nil, newGoAppError(GoAppCodeRefused, "Go apps are switched off in this network", nil)
	}
	access := args.access()
	if len(access) == 0 {
		return nil, errGoAppRefused
	}
	secrets, now := self.secrets(identity.NetworkId), self.sidecar.statementTime()
	held, err := loadGoAppDelegation(secrets, args.sha256)
	if err != nil {
		return nil, err
	}
	defer func() {
		if returnErr != nil && held != nil {
			held.erase()
		}
	}()
	if held != nil && state.Delegation(held.Id) == nil {
		// it was filed, and its answer was lost
		if err := client.CatchUp(ctx); err != nil {
			return nil, err
		}
		state = client.VerifiedState()
	}
	if held != nil && !held.stands(state, identity.SidecarId, args.appKey, access, now) {
		if err := self.end(ctx, client, identity, secrets, held); err != nil {
			return nil, err
		}
		held = nil
	}
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	if held == nil {
		if held, err = self.make(ctx, act, state, identity, args, now); err != nil {
			return nil, err
		}
		// before the log has it, so nothing stands there that this device can't end
		if err := held.save(secrets); err != nil {
			return nil, err
		}
	}
	if err := self.grant(ctx, client, act, state, identity, held, access, now); err != nil {
		return nil, err
	}
	return held, nil
}

// Adds a new Delegation for the file to the act, and tells the person's devices whose it is.
func (self *goAppDelegations) make(ctx context.Context, act *sidecarAct, state *ConfigState, identity *SidecarIdentity, args *goAppJoinArgs, now time.Time) (*goAppDelegation, error) {
	memberId, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return nil, newGoAppError(GoAppCodeRefused, "this device signs for no member of the network, so no Go app can sign from it", nil)
	}
	writer := &goAppWriter{AppKey: args.appKey, Name: args.name, Sha256: args.sha256, DeviceId: identity.SidecarId, Salt: make([]byte, sha256.Size)}
	if _, err := io.ReadFull(rand.Reader, writer.Salt); err != nil {
		return nil, err
	}
	signingSeed, err := newSidecarKeySeed(rand.Reader, "delegation_signing_seed", bridge.SigningSeedByteCount)
	if err != nil {
		return nil, err
	}
	readerSeed, err := newSidecarKeySeed(rand.Reader, "delegation_reader_seed", authKeySeedByteCount)
	if err != nil {
		clear(signingSeed)
		return nil, err
	}
	lifetime := min(goAppDelegationLifetime, state.delegationMaxLifetime()-goAppDelegationRest)
	held := &goAppDelegation{AppKey: args.appKey, Sha256: args.sha256, TagId: GoAppTagAtom(memberId, writer.goApp()),
		SigningSeed: signingSeed, ReaderSeed: readerSeed, EndMillis: now.Add(lifetime).UnixMilli()}
	err = func() error {
		signingKey, err := bridge.NewSigningKey(signingSeed)
		if err != nil {
			return err
		}
		readerKey, err := LoadGkmDelegationKey(readerSeed)
		if err != nil {
			return err
		}
		if err := act.Add(bridge.SignedType_SIGNED_DELEGATION, &protocol.Delegation{
			Pubkey: signingKey.PublicKey(), ReaderXwingPublicKey: readerKey.PublicKey().Bytes(), TagIds: [][]byte{held.TagId.Bytes()},
			MaxAdmits: goAppDelegationMaxAdmits, NotAfter: held.EndMillis, GoApp: writer.goApp(),
		}); err != nil {
			return err
		}
		held.Id = act.statementId(0)
		_, err = changeGoAppFile(ctx, self.store, goAppWriterPath(held.TagId), func(current *goAppWriter) (bool, error) {
			*current = *writer
			return true, nil
		})
		return err
	}()
	if err != nil {
		held.erase()
		return nil, err
	}
	return held, nil
}

// Adds the grants that the tag lacks, and has the act land. A repo whose grants aren't this device's to give is left out:
// a call that reaches for it is refused.
func (self *goAppDelegations) grant(ctx context.Context, client *ConfigClient, act *sidecarAct, state *ConfigState, identity *SidecarIdentity,
	held *goAppDelegation, access map[Id]bool, now time.Time) error {
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	granted := acl.goAppGrants(held.TagId, now)
	for _, repoId := range slices.SortedFunc(maps.Keys(access), Id.Cmp) {
		write := access[repoId]
		if grantedWrite, ok := granted[repoId]; ok && (grantedWrite || !write) || !acl.goAppMayShare(identity.SidecarId, repoId) {
			continue
		}
		if err := act.Add(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			RepoId: repoId.Bytes(), Subject: held.TagId.Bytes(), Role: goAppGrantRole(write), Expires: held.EndMillis,
		}); err != nil {
			return err
		}
	}
	return self.land(ctx, client, act)
}

// Signs and files the act, and waits until this device's log has it. One without a statement is done.
func (self *goAppDelegations) land(ctx context.Context, client *ConfigClient, act *sidecarAct) error {
	if len(act.statements) == 0 {
		return nil
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return err
	}
	last := uint64(0)
	for _, pin := range pins {
		last = max(last, pin.GetVersion())
	}
	return goAppAwaitLog(ctx, client, last)
}

// Waits until the log here holds entry n.
func goAppAwaitLog(ctx context.Context, client *ConfigClient, n uint64) error {
	if err := client.CatchUp(ctx); err != nil {
		return err
	}
	_, err := client.WaitFor(ctx, n)
	return err
}

// Ends one: its seeds go first, whatever becomes of the rest, and it is forgotten once the log says that it ended. The
// caller holds the lock.
func (self *goAppDelegations) end(ctx context.Context, client *ConfigClient, identity *SidecarIdentity, secrets SidecarSecrets, held *goAppDelegation) error {
	held.erase()
	if err := held.save(secrets); err != nil {
		return err
	}
	// one whose answer was lost may be there by now
	if err := client.CatchUp(ctx); err != nil {
		return err
	}
	row := client.VerifiedState().Delegation(held.Id)
	if row != nil && row.GetEndedAt() == 0 && bytes.Equal(row.GetSigner(), identity.SidecarId.Bytes()) {
		act, err := self.sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			return err
		}
		if err := act.Add(bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{DelegationId: held.Id}); err != nil {
			return err
		}
		if err := self.land(ctx, client, act); err != nil {
			return err
		}
	}
	// without a row it never landed, and if it does yet nobody holds its keys and it may reach nothing
	return secrets.Delete(goAppSecretPrefix + held.Sha256)
}

// Ends those that stand on nothing any more. access answers what a Go app's file may use now, nothing for one that isn't
// the Go app's any more.
func (self *goAppDelegations) settle(ctx context.Context, access func(appKey string, sha256 string) (map[Id]bool, error)) error {
	if err := recordLockContext(ctx, &self.lock); err != nil {
		return err
	}
	defer self.lock.Unlock()
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil
	}
	secrets := self.secrets(identity.NetworkId)
	names, err := secrets.List(goAppSecretPrefix)
	if err != nil {
		return err
	}
	var failed error
	for _, name := range names {
		failed = errors.Join(failed, self.settleOne(ctx, identity, secrets, strings.TrimPrefix(name, goAppSecretPrefix), access))
	}
	return failed
}

// Ends one where it is due.
func (self *goAppDelegations) settleOne(ctx context.Context, identity *SidecarIdentity, secrets SidecarSecrets, sha256 string, access func(appKey string, sha256 string) (map[Id]bool, error)) error {
	held, err := loadGoAppDelegation(secrets, sha256)
	if err != nil || held == nil {
		return err
	}
	defer held.erase()
	client, state, _, logErr := self.log()
	if len(held.SigningSeed) != 0 {
		allowed, err := access(held.AppKey, held.Sha256)
		if err != nil {
			return err
		}
		beyond := false
		if logErr == nil {
			acl, err := state.Acl()
			if err != nil {
				return err
			}
			beyond = goAppAccessBeyond(acl.goAppGrants(held.TagId, self.sidecar.statementTime()), allowed)
		}
		if len(allowed) != 0 && !beyond {
			return nil
		}
		held.erase()
		if err := held.save(secrets); err != nil {
			return err
		}
	}
	if logErr != nil {
		// the log hears of it once it is reached
		return logErr
	}
	return self.end(ctx, client, identity, secrets, held)
}

// A sidecar's admission signed by the Delegation, up to endMillis.
func (self *goAppDelegation) admit(state *ConfigState, identity *SidecarIdentity, endMillis int64, statementNotAfterMs int64) ([]byte, error) {
	signed, err := newDelegationSidecarAdmit(&sidecarDelegationAdmitArgs{
		networkId: identity.NetworkId, identity: identity, delegation: state.Delegation(self.Id), at: state.Pin(),
		// it erases the seed that it gets
		bundle:    &AuthKeyBundle{DelegationId: self.Id, DelegationSigningSeed: slices.Clone(self.SigningSeed), TagIds: [][]byte{self.TagId.Bytes()}},
		ephemeral: true, admitNotAfterMs: min(endMillis, self.EndMillis), statementNotAfterMs: statementNotAfterMs, random: rand.Reader,
	})
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// Its recipient among a repo key's wraps, for the notes of a log.
func (self *goAppDelegation) String() string {
	return "goAppDelegation{" + hex.EncodeToString(self.Id[:min(8, len(self.Id))]) + "}"
}
