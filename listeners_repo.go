// The dedicated network listeners repository (DESIGN-COMPUTE §26.6). Storage recognizes it, but its signed
// feature stays unregistered until the publishing and reach rules are ready. Nothing here publishes a list.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Binds creation to a signed post-base feature position, before the access-log statement is checked.
func configAclListenersRepoFeature(state *ConfigState, statement *configStatement) error {
	create, ok := statement.body.(*protocol.RepoCreate)
	if !ok || statement.signedType != bridge.SignedType_SIGNED_REPO_CREATE ||
		create.GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS {
		return nil
	}
	return state.RequireAuthFeature(AuthFeatureListeners, statement.n)
}

// The singleton is never deleted, and a second id cannot become the listeners repository.
func aclListenersRepoStands(repos []*protocol.AclRepo) bool {
	return slices.ContainsFunc(repos, func(repo *protocol.AclRepo) bool {
		return repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS
	})
}

// This row's only mutable fields are the reader-set shrink position and time. The enclosing index also checks
// the id and singleton.
func aclListenersRepoRowFits(repo *protocol.AclRepo) bool {
	return len(repo.GetOwnerMemberId()) == 0 && len(repo.GetConsentedSidecarIds()) == 0 &&
		len(repo.GetAdmins()) == 0 && len(repo.GetGrants()) == 0 && len(repo.GetShares()) == 0 &&
		len(repo.GetRevokes()) == 0 && repo.GetDeletion() == nil &&
		repo.GetLock() == protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNSPECIFIED &&
		len(repo.GetPrefixRules()) == 0 && len(repo.GetLabelMac()) == 0 &&
		repo.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE
}

// The directory of per-sidecar inventory slots.
const listenersFilePathPrefix = "s/"

// The path of the sidecar's sole inventory slot.
func ListenersFilePath(sidecarId Id) string {
	return listenersFilePathPrefix + sidecarId.String()
}

// A slot names exactly one canonical, nonzero sidecar id.
func listenersPathSidecarId(path string) (Id, bool) {
	text, ok := strings.CutPrefix(path, listenersFilePathPrefix)
	if !ok {
		return Id{}, false
	}
	id, err := ParseId(text)
	return id, err == nil && id != (Id{}) && path == ListenersFilePath(id)
}

// Only a standing config writer may administer the singleton. A repo admin row never confers that authority.
func listenersRepoConfigWriter(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) bool {
	if config, ok := view.(interface {
		Acl() (*AclState, error)
		TimeMs() int64
	}); ok {
		if now.IsZero() {
			now = time.UnixMilli(config.TimeMs())
		}
		acl, err := config.Acl()
		return err == nil && acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceGkm, now).Rights.Has(AclEvsAdmin)
	}
	config, ok := view.(interface{ IsConfigWriter(Id) bool })
	if !ok {
		return false
	}
	row := view.SidecarRow(sidecarId)
	return gkmRowStanding(row) && gkmRowMemberDevice(row) && !gkmRowReadOnly(row) && config.IsConfigWriter(sidecarId)
}

// Writing the repo and still reading it at now is required. The latter includes expiry and suspension.
func listenersRepoWriter(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) bool {
	if view == nil {
		return false
	}
	if config, ok := view.(interface{ Acl() (*AclState, error) }); ok {
		acl, err := config.Acl()
		return err == nil && acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsWrite)
	}
	row := view.SidecarRow(sidecarId)
	return gkmRowStanding(row) && !gkmRowReadOnly(row) &&
		slices.Contains(view.RepoWriters(repoId), sidecarId) &&
		slices.Contains(view.RepoReadersAt(repoId, now), sidecarId)
}

// Only a permanent revocation counts as removal for a cleanup. Parking and suspension are reversible.
func listenersRepoCanRemove(view GkmAuthView, repoId Id, signerId Id, targetId Id, now time.Time) bool {
	return listenersRepoConfigWriter(view, repoId, signerId, now) && view.SidecarRow(targetId).GetRevokedAt() != 0
}

// A policy decision on a plaintext slot, made before ordinary writes fetch keys or build a plan.
func checkListenersRepoWrite(view GkmAuthView, repoId Id, signerId Id, refName []byte, writes []*EvsPathWrite, flags uint32, now time.Time) error {
	refused := func(reason string) error {
		return fmt.Errorf("%w: listeners repo %s", ErrEvsWriteInvalid, reason)
	}
	if (refName != nil && !bytes.Equal(refName, EvsMainRefName)) || flags != 0 || len(writes) != 1 || writes[0] == nil {
		return refused("takes one slot operation on main")
	}
	write := writes[0]
	targetId, ok := listenersPathSidecarId(write.Path)
	if !ok || !listenersRepoWriter(view, repoId, signerId, now) {
		return refused("requires a canonical slot and an admitted writer")
	}
	if write.Remove {
		if write.Content != nil || !listenersRepoCanRemove(view, repoId, signerId, targetId, now) {
			return refused("cleanup requires a config writer and a revoked slot owner")
		}
		return nil
	}
	if targetId != signerId || write.Content == nil || write.Touch ||
		(write.Mode != 0 && write.Mode != EvsGitModeFile) {
		return refused("takes a regular file in the signer's slot")
	}
	return nil
}

// The listener shape visible in every signed push. The server can check flags and mode without learning a name.
// Path epochs relocate the same signed versions after key rotation; they introduce no inventory content.
func EvsCheckListenersRepoRef(push *protocol.EvsPush) error {
	const flags = uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH | protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	if protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE ||
		protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED ||
		len(push.GetOwnerSidecarId()) != 0 || push.GetFlags()&^flags != 0 {
		return fmt.Errorf("%w: a listeners repo takes shared file-mode pushes and path epoch maintenance", ErrEvsStatementRefused)
	}
	return nil
}

// Generic views have not been made safe for signed listener slots. Read named slots with ReadHead or ReadVersion.
var ErrListenersRepoViewNotBuilt = errors.New("evs: this generic view is not supported for the listeners repo")

// The current verified state for the listeners kind. A nil view and no error means a verified different kind,
// never an unavailable config or an unknown repo.
func (self *EvsRepo) listenersRepoState() (GkmAuthView, error) {
	view, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	row := view.Repo(self.repoId)
	if row == nil || !aclRepoKindKnown(row.GetKind()) {
		return nil, fmt.Errorf("%w: the config does not identify the repo kind", ErrEvsNoConfig)
	}
	if row.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		return view, nil
	}
	return nil, nil
}

// An unclassified repo must wait for signed config. A known listeners repo takes only verified slot reads.
func (self *EvsRepo) checkListenersGenericView() error {
	view, err := self.listenersRepoState()
	if err != nil {
		return err
	}
	if view != nil {
		return ErrListenersRepoViewNotBuilt
	}
	return nil
}

// Refuses an unnamed or noncanonical slot before reading it. A raw ref id must still identify main.
func (self *EvsRepo) checkListenersRepoRead(ctx context.Context, refId Id, args *EvsReadArgs) error {
	_, valid := listenersPathSidecarId(args.Path)
	if !valid || (args.RefName != nil && !bytes.Equal(args.RefName, EvsMainRefName)) {
		return fmt.Errorf("%w: listeners repo reads require a canonical slot on main", ErrEvsVersionIgnored)
	}
	mainRefId, err := self.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return err
	}
	if mainRefId != refId {
		return fmt.Errorf("%w: listeners repo reads require main", ErrEvsVersionIgnored)
	}
	return nil
}

// The signed event the read verified, including a removal the head walk proved after its marker aged out.
func listenersRepoReadStatement(version *EvsVerifiedPath) *EvsStatement {
	if version.Absent && version.WalkedRemoval != nil {
		return version.WalkedRemoval.Statement
	}
	return version.Statement
}

// Checks signed attribution before reconstruction releases any bytes. Cleanup needs a proved config writer and
// revoked target at its own pin. A removal of a parent directory cannot stand for a slot cleanup.
func checkListenersRepoReadVersion(view GkmAuthView, repoId Id, path string, version *EvsVerifiedPath, now time.Time) error {
	if version.Absent && version.WalkedRemoval == nil {
		return nil
	}
	targetId, valid := listenersPathSidecarId(path)
	statement := listenersRepoReadStatement(version)
	if !valid || version.Base != nil || statement == nil {
		return ErrEvsVersionIgnored
	}
	push := statement.Push
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil || !listenersRepoWriter(view, repoId, signerId, now) {
		return ErrEvsVersionIgnored
	}
	if version.Removal != nil || version.Absent {
		changePath := version.ChangePath
		if version.Absent {
			changePath = version.WalkedRemoval.ChangePath
		}
		at, err := view.At(push.GetAuth())
		if len(changePath) != 2 || err != nil || !listenersRepoCanRemove(at, repoId, signerId, targetId, time.Time{}) {
			return ErrEvsVersionIgnored
		}
		return nil
	}
	if targetId != signerId || version.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) ||
		version.Entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		return ErrEvsVersionIgnored
	}
	return nil
}
