//go:build !ios_extension

// Folder rules that name a role, kept up to date with the role's people (owner decision 1595; acl_prefix_role.go).
//
//	who     every device whose sidecar may file the repo's rules, a repo admin's or a config writer's, that reads the set in
//	        force. One that a person has to confirm for, a browser's or one that the log asks for a key, files nothing on its
//	        own: the page says that a role's people changed and takes the person's word (PrefixRolesState's Asks)
//	what    the set in force with each role's people as the verified state has them, and nothing else changed
//	when    RoleRefileDelay after this device first saw exactly this difference, and up to RoleRefileJitter more by its own id
//	        and the repo's. When it was seen is kept under prefix_roles/<repo_id>, so an app that is closed in between files
//	        it when it is opened again. Before it signs the filer compares again, so a second device finds nothing left to do
//	bounds  none from RoleRefileSetMaxCount sets of the repo on, which leaves the rest of SetMaxCount to people
//
// One pass runs at a time, on the component's prefix loop (evs_component.go).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sealed store's directory of what a repo's roles wait for.
const evsPrefixRolesDirectory = "prefix_roles/"

// How the people of a repo's roles stand to its rules, as one device sees it.
type EvsPrefixRolesState struct {
	// The people of a role changed since the rules were filed.
	Changed bool `json:"changed,omitempty"`
	// This device may file them.
	MayFile bool `json:"may_file,omitempty"`
	// It files them only on its person's word.
	Asks bool `json:"asks,omitempty"`
	// When it files them on its own, ms since the epoch; 0 where it doesn't.
	DueMillis int64 `json:"due_millis,omitempty"`
}

// What the store keeps: the difference this device saw, and when it did first.
type evsPrefixRolesSeen struct {
	Difference string `json:"difference"`
	SinceMs    int64  `json:"since_ms"`
}

// Whether the device sidecarId may file the repo's rules at this state, as AclState.checkRepoPrefixRules judges it.
func aclPrefixMayFile(state *ConfigState, repoId Id, sidecarId Id) bool {
	return directoryRepoAdminIn(state, repoId, sidecarId, state.n) || state.IsConfigWriter(sidecarId)
}

// Whether a filing by this device takes its person's presence: in a browser always, and where the log asks for a key.
func (self *Sidecar) prefixRulesAsk(state *ConfigState, sidecarId Id) bool {
	if self.asksInBrowser() {
		return true
	}
	body, err := proto.Marshal(&protocol.RepoPrefixRules{})
	return err != nil || state.PresenceRequired(&SidecarStatement{SignerId: sidecarId, Type: bridge.SignedType_SIGNED_REPO_PREFIX_RULES, Body: body})
}

// How the people of repoId's roles stand to its rules now. Nothing is filed.
func (self *Sidecar) PrefixRolesState(ctx context.Context, client *EvsClient, repoId Id) (*EvsPrefixRolesState, error) {
	identity := self.Identity()
	judge := client.prefixJudge()
	if identity == nil || judge == nil {
		return nil, ErrSidecarNoIdentity
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	inForce, unread, err := judge.inForce(ctx, state, repoId)
	if err != nil || unread != nil || inForce == nil {
		return &EvsPrefixRolesState{}, err
	}
	return judge.rolesState(self, state, state.Repo(repoId), inForce, identity.SidecarId)
}

// The set in force at the state, or the one that this device can't read, nil for none of either.
func (self *evsPrefixJudge) inForce(ctx context.Context, state *ConfigState, repoId Id) (inForce *AclPrefixRuleSet, unread *AclPrefixRuleSet, err error) {
	rows := state.Repo(repoId).GetPrefixRules()
	if len(rows) == 0 {
		return nil, nil, nil
	}
	sets, err := self.setsOf(ctx, repoId, state)
	if err != nil {
		return nil, nil, err
	}
	set, verdict, decided := aclPrefixSetInForce(rows, sets, state.Pin().GetVersion())
	if decided && (verdict.Outcome == AclPrefixWait || verdict.Outcome == AclPrefixUpdate) {
		if unread = aclPrefixSetAt(sets, verdict.SetAt); unread == nil {
			unread = &AclPrefixRuleSet{At: verdict.SetAt, State: AclPrefixSetPending}
		}
		return nil, unread, nil
	}
	return set, nil, nil
}

func (self *evsPrefixJudge) rolesState(running *Sidecar, state *ConfigState, repo *protocol.AclRepo, inForce *AclPrefixRuleSet, sidecarId Id) (*EvsPrefixRolesState, error) {
	standing := &EvsPrefixRolesState{}
	repoId, err := IdFromBytes(repo.GetRepoId())
	if err != nil {
		return nil, err
	}
	name := evsPrefixRolesDirectory + repoId.String()
	if len(inForce.Roles) == 0 {
		return standing, self.forgetRoles(name)
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	now, changed := aclPrefixRolesNow(state, acl, inForce.asFiled())
	if !changed {
		return standing, self.forgetRoles(name)
	}
	standing.Changed, standing.MayFile = true, aclPrefixMayFile(state, repoId, sidecarId)
	if !standing.MayFile {
		return standing, nil
	}
	if standing.Asks = running.prefixRulesAsk(state, sidecarId) || self.settings.RoleRefileSetMaxCount <= len(repo.GetPrefixRules()); standing.Asks {
		return standing, nil
	}
	since, err := self.rolesSeen(name, inForce.At, now)
	if err != nil {
		return nil, err
	}
	wait := self.settings.RoleRefileDelay + evsPrefixRepairJitter(sidecarId, repoId, self.settings.RoleRefileJitter)
	standing.DueMillis = since.Add(wait).UnixMilli()
	return standing, nil
}

// When this device first saw that the set at a position should say wanted, now where it is the first time.
func (self *evsPrefixJudge) rolesSeen(name string, at uint64, wanted *protocol.PrefixRuleSet) (time.Time, error) {
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(wanted)
	if err != nil {
		return time.Time{}, err
	}
	digest := sha256.Sum256(append(fmt.Appendf(nil, "%d:", at), encoded...))
	difference := hex.EncodeToString(digest[:])
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	seen, now := &evsPrefixRolesSeen{}, self.client.clock.Now()
	found, err := aclPrefixReadStoreJson(self.client.args.Store, name, seen)
	if err != nil {
		return time.Time{}, err
	}
	if found && seen.Difference == difference && seen.SinceMs <= now.UnixMilli() {
		return time.UnixMilli(seen.SinceMs), nil
	}
	data, err := json.Marshal(&evsPrefixRolesSeen{Difference: difference, SinceMs: now.UnixMilli()})
	if err != nil {
		return time.Time{}, err
	}
	return now, aclPrefixWriteStoreFile(self.client.args.Store, name, data)
}

func (self *evsPrefixJudge) forgetRoles(name string) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	if found, err := aclPrefixReadStoreJson(self.client.args.Store, name, &evsPrefixRolesSeen{}); err != nil || !found {
		return err
	}
	return self.client.args.Store.Remove(name)
}

// One pass over every repo with rules: what is due is filed. What fails is logged by repo and tried again at the next pass.
func (self *Sidecar) passPrefixRoles(ctx context.Context, client *EvsClient) {
	identity := self.Identity()
	judge := client.prefixJudge()
	if identity == nil || judge == nil {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	acl, err := state.Acl()
	if err != nil {
		return
	}
	for _, repoId := range acl.RepoIds() {
		repo := state.Repo(repoId)
		if ctx.Err() != nil {
			return
		}
		if len(repo.GetPrefixRules()) == 0 || repo.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || !aclPrefixMayFile(state, repoId, identity.SidecarId) {
			continue
		}
		inForce, _, err := judge.inForce(ctx, state, repoId)
		if err != nil || inForce == nil {
			continue
		}
		standing, err := judge.rolesState(self, state, repo, inForce, identity.SidecarId)
		if err != nil || standing.DueMillis == 0 || client.clock.Now().UnixMilli() < standing.DueMillis {
			continue
		}
		newest, _ := AclPrefixRulesNewestAt(repo)
		request := &AclPrefixRulesRequest{RepoId: repoId, Change: AclPrefixRulesRoles, SawAt: &newest}
		switch _, err := self.FilePrefixRules(ctx, client, request, SidecarActStanding, nil); {
		case err == nil, errors.Is(err, ErrAclPrefixRulesSame), errors.Is(err, ErrAclPrefixRulesMoved):
		default:
			self.log.Infof("[evs]the folder rules of repo %s wait for a role's people: %v", repoId, err)
		}
	}
}

// The Sidecar that this client works for, nil for a client on its own.
func (self *EvsClient) lookupSidecar() *Sidecar {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.effectLookupSidecar
}
