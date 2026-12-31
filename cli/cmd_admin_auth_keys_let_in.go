// The keys whose devices come in with a role, and without a question (ur admin auth-keys; DESIGN §7.8, §7.9; 1430).
//
//	--role, --tag    what the key's devices are: an own role of the Team, or one of the policy's tags. The person has to
//	                 own the tag, by the rules in force
//	--pre-approved   nobody is asked when a device comes with the key. This device signs that for as many devices and as
//	                 long as the key says, and the server never sees what a device proves it with
//	--name           what the key is called, in the network's encrypted config: the server doesn't know it
//
// The daemon signs and names. The secrets of the statement are made here, joined to the key that is shown once, and
// erased: only their public halves go to the daemon.

package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// How much earlier than its key a statement may end (sidecar's PreApprovalSettings.LifetimeMargin, and the clocks of two
// devices).
const urAuthKeyStatementSlack = 30 * time.Minute

// What create makes a key of.
type urAuthKeyAsked struct {
	lifetime    time.Duration
	uses        int
	ephemeral   bool
	name        string
	role        string
	tag         string
	preApproved bool
	// role's or tag's, in the server's form, and as a line says it
	tagId sidecar.Id
	shown string
}

// The rest of create's options, refused before anybody signs in.
func (self *urAuthKeyAsked) read(options docopt.Opts) error {
	self.ephemeral, self.preApproved = urOptionBool(options, "--ephemeral"), urOptionBool(options, "--pre-approved")
	self.role, self.tag = urOptionString(options, "--role"), strings.TrimPrefix(urOptionString(options, "--tag"), "tag:")
	name, err := sidecar.ConfigAuthKeyNameOf(urOptionString(options, "--name"), nil)
	if err != nil {
		return err
	}
	self.name = name
	if self.preApproved && self.role == "" && self.tag == "" {
		return errors.New("--pre-approved takes a role or a tag that the devices come in with: add --role=<role> or --tag=<tag>")
	}
	return nil
}

func (self *urAuthKeyAsked) needsDaemon() bool {
	return self.role != "" || self.tag != "" || self.name != ""
}

// Whether the key can be made as asked, before anything is: the role's tag by the policy in force, the statement that
// this device would sign, and the config that keeps the name.
func (self *urAuthKeyAsked) check(ctx context.Context, cli *urCli, network string) error {
	if self.name != "" {
		if _, err := cli.urAuthKeyNames(ctx, network); err != nil {
			return fmt.Errorf("no key was made, since this device can't keep its name: %w", err)
		}
	}
	if self.role == "" && self.tag == "" {
		return nil
	}
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	key, unknown := sidecar.AclSelector{Kind: sidecar.AclSelectorTag, Name: self.tag}.String(), "no tag called "+self.tag+". ur acl show lists them"
	self.shown = "the tag " + self.tag
	if self.role != "" {
		unknown = "no role of the Team's own is called " + self.role + ", or it has no tag for devices. ur acl role list shows them"
		self.shown, key = "the role "+self.role, ""
		for _, role := range access.Roles {
			if role != nil && role.Kind == sidecar.TeamAccessRoleOwn && (strings.EqualFold(role.Name, self.role) || role.RoleId != nil && sidecar.ToolIdNames(self.role, *role.RoleId)) {
				key = role.Tag
			}
		}
	}
	index := slices.IndexFunc(access.Roles, func(role *sidecar.TeamAccessRole) bool {
		return role != nil && role.Kind == sidecar.TeamAccessRoleTag && key != "" && role.Key == key
	})
	if index < 0 {
		return errors.New(sidecar.HarnessSanitizeLine(unknown))
	}
	tag := access.Roles[index]
	tagId, err := hex.DecodeString(tag.TagId)
	if err != nil {
		return err
	}
	if self.tagId, err = sidecar.IdFromBytes(tagId); err != nil {
		return err
	}
	if !tag.MayApply {
		return errors.New(sidecar.HarnessSanitizeLine(self.shown + " isn't yours to give to devices: the access rules name its owners"))
	}
	if !self.preApproved {
		return nil
	}
	reply := &sidecar.DaemonAuthKeyApproveCheckReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAuthKeyApproveCheck, &sidecar.DaemonAuthKeyApproveCheckParams{Network: network, TagIds: []sidecar.Id{self.tagId}}, false, reply); err != nil {
		return err
	}
	switch reply.Reason {
	case "":
		return nil
	case sidecar.AuthKeyApproveNoStorage:
		return errors.New("no key was made: this network's storage is on this device alone, so no other device can come in by itself. Move the storage first: ur storage migrate")
	}
	return errors.New("no key was made: " + sidecar.HarnessSanitizeLine(reply.Message))
}

// What the question says of the devices that come with the key.
func (self *urAuthKeyAsked) lines() []string {
	lines := []string{}
	if self.shown != "" {
		lines = append(lines, sidecar.HarnessSanitizeLine("They come in with "+self.shown+", and belong to no person."))
	}
	if self.preApproved {
		return append(lines, "Nobody is asked: a device with this key is in at once. Keep the key as safe as a password.", "This computer asks you to unlock it for that.")
	}
	return append(lines, "A device added with this key still waits for approval.")
}

// The key with what lets its devices in, and the statement's id. The key is ended where the statement didn't come.
func (self *urAuthKeyAsked) approve(ctx context.Context, cli *urCli, person *urPersonSignIn, authKeyId sidecar.Id, authKey string, expire time.Time) (string, []byte, error) {
	made, delegationId, err := self.sign(ctx, cli, person.networkId.String(), authKey, expire)
	if err == nil {
		return made, delegationId, nil
	}
	if revokeErr := person.send(ctx, http.MethodPost, "/network/auth-key-revoke", map[string]any{"auth_key_id": authKeyId}, &struct{}{}); revokeErr != nil {
		return "", nil, fmt.Errorf("its devices couldn't be let in beforehand, and the key %s still stands: %w. End it with ur admin auth-keys revoke: %w", authKeyId, err, revokeErr)
	}
	return "", nil, fmt.Errorf("no key was made: %w", err)
}

func (self *urAuthKeyAsked) sign(ctx context.Context, cli *urCli, network string, authKey string, expire time.Time) (string, []byte, error) {
	approval, err := sidecar.NewPreApproval(&sidecar.PreApprovalArgs{AuthKey: authKey, TagIds: []sidecar.Id{self.tagId}, MaxUses: self.uses, NotAfter: expire})
	if err != nil {
		return "", nil, err
	}
	defer approval.Erase()
	statement, reply := approval.Statement(), &sidecar.DaemonAuthKeyApproveReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodAuthKeyApprove, &sidecar.DaemonAuthKeyApproveParams{
		Network: network, SigningPublicKey: statement.SigningPublicKey, ReaderPublicKey: statement.ReaderPublicKey, TagIds: statement.TagIds,
		MaxUses: statement.MaxUses, NotAfterMs: statement.NotAfter.UnixMilli(),
	}, reply); err != nil {
		return "", nil, err
	}
	if reply.Refusal != nil {
		if reason, ok := strings.CutPrefix(reply.Refusal.Code, sidecar.DaemonRecoveryUnlockPrefix); ok {
			return "", nil, urAuthKeyUnlockError(sidecar.PersonUnlockReason(reason))
		}
		return "", nil, urDeviceRefusalError(reply.Refusal)
	}
	signed, err := reply.Signed()
	if err != nil {
		return "", nil, err
	}
	made, err := approval.AuthKey(signed)
	if err != nil {
		return "", nil, err
	}
	return made, signed.DelegationId, nil
}

// Why the statement wasn't signed: this computer wasn't unlocked for it. One that asked its person before and has nothing to
// ask with now signs none (the root's person_unlock_device.go), so the words say where the person can make the key.
func urAuthKeyUnlockError(reason sidecar.PersonUnlockReason) error {
	text := urKeyUnlockRefusalWords(reason)
	if reason.Unavailable() {
		text += ". Make the key in the app on another device of yours, or leave out --pre-approved, and each device with the key waits for your approval"
	}
	return errors.New(text)
}

// The names of the network's keys by id, each with its statement's id in hex.
func (self *urCli) urAuthKeyNames(ctx context.Context, network string) (map[sidecar.Id]*sidecar.DaemonAuthKeyName, error) {
	reply := &sidecar.DaemonAuthKeyNamesReply{}
	if err := self.callDaemon(ctx, sidecar.DaemonMethodAuthKeyNames, &sidecar.DaemonAuthKeyNamesParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	names := map[sidecar.Id]*sidecar.DaemonAuthKeyName{}
	for _, named := range reply.Names {
		if named != nil {
			names[named.AuthKeyId] = named
		}
	}
	return names, nil
}

// What this device knows of the server's keys: their names, and the statements that still let their devices in.
type urAuthKeysKnown struct {
	names map[sidecar.Id]*sidecar.DaemonAuthKeyName
	// by the key's id
	standing map[sidecar.Id]*urDelegationItem
	// of no key in the list
	others []*urDelegationItem
}

// Nothing where no daemon answers here or it isn't in the network: the server's list is whole without it.
func (self *urCli) urAuthKeysKnown(ctx context.Context, network string, keys []*urAuthKey) *urAuthKeysKnown {
	known := &urAuthKeysKnown{names: map[sidecar.Id]*sidecar.DaemonAuthKeyName{}, standing: map[sidecar.Id]*urDelegationItem{}}
	if !self.daemonAnswers(ctx) {
		return known
	}
	if names, err := self.urAuthKeyNames(ctx, network); err == nil {
		known.names = names
	}
	reply := &urDelegationsReply{}
	if err := self.callDaemon(ctx, urMethodAdminDelegations, &urNetworkParams{Network: network}, false, reply); err != nil {
		return known
	}
	known.take(reply.Items, keys)
	return known
}

// Puts each statement that still lets devices in to its key. Two that fit one key are of no key that anybody can tell, so
// both are listed apart: ending that key ends neither by mistake.
func (self *urAuthKeysKnown) take(items []*urDelegationItem, keys []*urAuthKey) {
	fits := map[sidecar.Id][]*urDelegationItem{}
	for _, item := range items {
		if item == nil || item.ForwardSidecarId != nil || item.GoApp || item.EndedAt != 0 || item.AdmissionsLeft == 0 || item.NotAfter <= time.Now().UnixMilli() {
			continue
		}
		if key := self.keyOf(item, keys); key != nil {
			fits[key.AuthKeyId] = append(fits[key.AuthKeyId], item)
		} else {
			self.others = append(self.others, item)
		}
	}
	for _, key := range keys {
		switch items := fits[key.AuthKeyId]; {
		case len(items) == 1:
			self.standing[key.AuthKeyId] = items[0]
		default:
			self.others = append(self.others, items...)
		}
	}
}

// The key that the statement is of: the one whose name says so, else the only one of its tags that ends with it.
func (self *urAuthKeysKnown) keyOf(item *urDelegationItem, keys []*urAuthKey) *urAuthKey {
	found := []*urAuthKey{}
	for _, key := range keys {
		if !key.PreApproved {
			continue
		}
		if named := self.names[key.AuthKeyId]; named != nil && named.DelegationId != "" {
			if named.DelegationId == item.DelegationId {
				return key
			}
			continue
		}
		tagIds := []string{}
		for _, tagId := range item.TagIds {
			tagIds = append(tagIds, hex.EncodeToString(tagId.Bytes()))
		}
		early := key.ExpireTime.Sub(time.UnixMilli(item.NotAfter))
		if slices.Equal(slices.Sorted(slices.Values(tagIds)), slices.Sorted(slices.Values(key.Tags))) && -time.Second < early && early <= urAuthKeyStatementSlack {
			found = append(found, key)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found[0]
}

// The key's line with its name, and what it lets in now.
func (self *urAuthKeysKnown) line(key *urAuthKey) string {
	line := key.line()
	if named := self.names[key.AuthKeyId]; named != nil && named.Name != "" {
		line = strings.Replace(line, key.AuthKeyId.String(), key.AuthKeyId.String()+"  "+sidecar.HarnessSanitizeLine(named.Name), 1)
	}
	if item := self.standing[key.AuthKeyId]; item != nil {
		line += "  " + urAuthKeyLetsIn(item)
	}
	return line
}

func urAuthKeyLetsIn(item *urDelegationItem) string {
	return fmt.Sprintf("lets in %d more without a question until %s", item.AdmissionsLeft, urAdminTeamDay(time.UnixMilli(item.NotAfter)))
}

// The statements that let devices in and are of no key in the list, which the server can't end.
func (self *urAuthKeysKnown) otherLines() []string {
	lines := []string{}
	for _, item := range self.others {
		lines = append(lines, "A key that isn't in this list "+urAuthKeyLetsIn(item)+". To end it: ur admin delegations revoke "+item.DelegationId)
	}
	return lines
}

// Ends the statement, under the daemon's presence prompt: the key lets nobody else in, whoever has a copy of it.
func (self *urCli) endUrAuthKeyStatement(ctx context.Context, network string, item *urDelegationItem) error {
	return self.callDaemonPresence(ctx, urMethodAdminDelegationRevoke, &urDelegationRevokeParams{Network: network, DelegationId: item.DelegationId}, nil)
}

// What let a device in, in a line's words; empty where the log doesn't say.
func urDeviceLetIn(letIn *sidecar.DeviceLetIn) string {
	if letIn == nil {
		return ""
	}
	person := sidecar.HarnessSanitizeLine(letIn.Person)
	switch letIn.Way {
	case sidecar.DeviceLetInFirst:
		return "the network's first device"
	case sidecar.DeviceLetInOwn:
		return "let in by another device of the same person"
	case sidecar.DeviceLetInPerson:
		return "let in by " + cmp.Or(person, "somebody of the Team")
	case sidecar.DeviceLetInKey:
		words := "let in by a key"
		if letIn.KeyName != "" {
			words = "let in by the key " + sidecar.HarnessSanitizeLine(letIn.KeyName)
		}
		if person != "" {
			words += " of " + person
		}
		if letIn.Role != "" {
			words += " as " + sidecar.HarnessSanitizeLine(letIn.Role)
		}
		return words
	}
	return ""
}
