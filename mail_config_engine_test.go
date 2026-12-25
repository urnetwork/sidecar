//go:build !sidecar_http && !ios_extension

// The mail's configuration under the starting policies' own engine, which the http build doesn't have.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A plain member of a Team, whose program was changed, writes the admin@ record itself: kind ADMIN, leading to their
// own mailbox. No other device honors it (§15.8; owner decision 1223): mail to none of admin's names reaches them, on
// the network's own domain or on a company's, whose names are looked up in the same records, and none of their mail
// passes as from one. An Owner's record is honored under each of the names, and a scope's member has admin@ of their
// own scope.
func TestMailConfigAMembersForgedAdminRecordIsHonoredByNobody(t *testing.T) {
	names := []string{"admin", "postmaster", "abuse", "administrator", "webmaster", "hostmaster"}
	for _, policy := range []string{"", string(AclTeamStartDocumentFor(AuthFeatureMailRules))} {
		world := newAclCompileWorld("a forged admin record")
		world.authFeatures = AuthFeatureMailRules
		world.tag("sidecar")
		owner, member := world.member("olga@team.example", bridge.MemberRole_MEMBER_ROLE_OWNER), world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
		ownerLaptop, memberLaptop, memberPhone := world.device("olga laptop", owner), world.device("dana laptop", member), world.device("dana phone", member)
		ownerMailbox := world.repo("olga mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, owner)
		memberMailbox := world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, member)
		if policy != "" {
			world.setPolicy(t, policy)
		}
		reader := func(repo *mailConfigTestRepo, sidecarId Id, scope string) *mailConfigTestDevice {
			device := newMailConfigTestDevice(t, repo, nil, sidecarId, func(args *MailConfigArgs) {
				args.Authority = &MailConfigAclAuthority{Engine: testAclMailEngine(t, world, sidecarId)}
				args.Scope = scope
				args.Clock = fixedClock{at: aclTestNow}
			})
			device.sync(t)
			return device
		}
		// whether a mail that sidecarId signed, From localPart, passes on the owner's device, which finds in config
		// where the address leads; a company's domain is the network's own names under another domain
		passes := func(config *MailConfig, sidecarId Id, address string) bool {
			t.Helper()
			ingest := &MailIngestAclAuthority{
				Engine: testAclMailEngine(t, world, ownerLaptop), Root: testMailConfigRoot, Clock: fixedClock{at: aclTestNow},
				OwnZone: func(zone MailZone) bool { return zone.Net == "acme" },
				CustomFrom: func(address string) (MailRecipient, bool) {
					recipient, _, ok := mailCustomAddress(MailZone{Net: "acme", Root: testMailConfigRoot}, address)
					return recipient, ok
				},
				Mailbox: func(ctx context.Context, address MailRecipient) (Id, error) {
					lookup, err := config.Resolve(ctx, address)
					if err != nil {
						return Id{}, err
					}
					return lookup.MailboxRepoId, nil
				},
			}
			may, err := ingest.MaySendAs(t.Context(), sidecarId, address)
			if err != nil {
				t.Fatalf("%s: %v", address, err)
			}
			return may
		}

		forged := newMailConfigTestRepo()
		adminPath := testMailConfigAddressPath(t, "admin@acme.root.example")
		forged.commit(adminPath, memberLaptop, testMailConfigAddressBytes(t, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, memberMailbox, memberLaptop))
		forged.commit(testMailConfigAddressPath(t, "dana@acme.root.example"), memberLaptop,
			testMailConfigAddressBytes(t, protocol.MailAddressKind_MAIL_ADDRESS_ID, memberMailbox, memberLaptop))
		// where the forged record would lead: a reader that asks for no more than that must refuse it too
		believes := newMailConfigTestDevice(t, forged, newMailConfigTestAuthority(), ownerLaptop, nil)
		believes.authority.grant(memberLaptop, "*")
		believes.sync(t)
		if lookup := believes.resolve(t, "admin@acme.root.example"); !lookup.Known || lookup.MailboxRepoId != memberMailbox {
			t.Fatalf("the forged record isn't one a reader would take for its form alone: %+v", lookup)
		}
		for _, sidecarId := range []Id{ownerLaptop, memberPhone, memberLaptop} {
			device := reader(forged, sidecarId, "")
			if lookup := device.resolve(t, "dana@acme.root.example"); !lookup.Known || lookup.MailboxRepoId != memberMailbox {
				t.Errorf("dana's own address: %+v", lookup)
			}
			for _, name := range names {
				if lookup := device.resolve(t, name+"@acme.root.example"); lookup.Known || lookup.MailboxRepoId != (Id{}) {
					t.Errorf("%s leads to the forger's mailbox: %+v", name, lookup)
				}
				for _, config := range []*MailConfig{device.config, believes.config} {
					for _, domain := range []string{"acme.root.example", "company.example"} {
						if passes(config, memberLaptop, name+"@"+domain) {
							t.Errorf("a member's mail passes as from %s@%s", name, domain)
						}
					}
				}
			}
			if !passes(device.config, memberLaptop, "dana@company.example") {
				t.Error("a member's mail doesn't pass as from their own address")
			}
		}
		// the member's own unchanged program doesn't write it either
		if _, err := reader(newMailConfigTestRepo(), memberLaptop, "").config.CreateAddress(t.Context(), &MailCreateAddressArgs{
			Kind: protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, MailboxRepoId: memberMailbox,
		}); !errors.Is(err, ErrMailConfigNoGrant) {
			t.Errorf("a member creates admin@: %v", err)
		}

		honest := newMailConfigTestRepo()
		honest.commit(adminPath, ownerLaptop, testMailConfigAddressBytes(t, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, ownerMailbox, ownerLaptop))
		device := reader(honest, memberPhone, "")
		for _, name := range names {
			if lookup := device.resolve(t, name+"@acme.root.example"); !lookup.Known || lookup.MailboxRepoId != ownerMailbox {
				t.Errorf("%s doesn't lead to the owner's mailbox: %+v", name, lookup)
			}
			if !passes(device.config, ownerLaptop, name+"@company.example") || passes(device.config, memberLaptop, name+"@company.example") {
				t.Errorf("%s isn't the owner's alone to send as", name)
			}
		}

		scoped := newMailConfigTestRepo()
		scoped.commit(testMailConfigAddressPath(t, "admin@sales.acme.root.example"), memberLaptop,
			testMailConfigAddressBytes(t, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, memberMailbox, memberLaptop))
		if lookup := reader(scoped, memberPhone, "sales").resolve(t, "postmaster@sales.acme.root.example"); !lookup.Known || lookup.MailboxRepoId != memberMailbox {
			t.Errorf("a scope's member doesn't have admin@ of the scope: %+v", lookup)
		}
	}
}

// Under the policies a network starts with, unchanged, the implicit one and a Team's own, each member's device makes an
// address of their own mailbox, which another device then finds; an Owner makes admin@ of theirs and a group's address
// before the group's repo is, and a member doesn't; and nobody makes one that leads to a colleague's mailbox (§15.8).
func TestMailConfigMembersMakeTheirAddressesUnderTheStartingPolicies(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy string
	}{
		{name: "the implicit document"},
		{name: "Team's starting document", policy: string(AclTeamStartDocumentFor(AuthFeatureMailRules))},
	} {
		world := newAclCompileWorld("starting policies")
		world.authFeatures = AuthFeatureMailRules
		world.tag("sidecar")
		olga, dana := world.member("olga@team.example", bridge.MemberRole_MEMBER_ROLE_OWNER), world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
		olgaPhone, danaPhone := world.device("olga phone", olga), world.device("dana phone", dana)
		olgaMailbox := world.repo("olga mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, olga)
		danaMailbox := world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, dana)
		if c.policy != "" {
			world.setPolicy(t, c.policy)
		}
		repo := newMailConfigTestRepo()
		device := func(sidecarId Id) *mailConfigTestDevice {
			return newMailConfigTestDevice(t, repo, nil, sidecarId, func(args *MailConfigArgs) {
				args.Authority = &MailConfigAclAuthority{Engine: testAclMailEngine(t, world, sidecarId)}
				args.Clock = fixedClock{at: aclTestNow}
			})
		}
		olgas, danas := device(olgaPhone), device(danaPhone)
		id, admin, group := protocol.MailAddressKind_MAIL_ADDRESS_ID, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, protocol.MailAddressKind_MAIL_ADDRESS_GROUP
		support := NewId()
		for _, one := range []struct {
			name    string
			device  *mailConfigTestDevice
			args    MailCreateAddressArgs
			refused bool
		}{
			{name: "dana's", device: danas, args: MailCreateAddressArgs{LocalPart: "dana", Kind: id, MailboxRepoId: danaMailbox}},
			{name: "olga's", device: olgas, args: MailCreateAddressArgs{LocalPart: "olga", Kind: id, MailboxRepoId: olgaMailbox}},
			{name: "dana's to olga's mailbox", device: danas, args: MailCreateAddressArgs{LocalPart: "boss", Kind: id, MailboxRepoId: olgaMailbox}, refused: true},
			{name: "olga's to dana's mailbox", device: olgas, args: MailCreateAddressArgs{LocalPart: "boss", Kind: id, MailboxRepoId: danaMailbox}, refused: true},
			{name: "dana's to nowhere", device: danas, args: MailCreateAddressArgs{LocalPart: "boss", Kind: id, MailboxRepoId: NewId()}, refused: true},
			{name: "dana's admin@", device: danas, args: MailCreateAddressArgs{Kind: admin, MailboxRepoId: danaMailbox}, refused: true},
			{name: "olga's admin@", device: olgas, args: MailCreateAddressArgs{Kind: admin, MailboxRepoId: olgaMailbox}},
			{name: "olga's group", device: olgas, args: MailCreateAddressArgs{LocalPart: "support", Kind: group, MailboxRepoId: support, MemberIds: []Id{olga, dana}}},
			{name: "dana's group", device: danas, args: MailCreateAddressArgs{LocalPart: "sales", Kind: group, MailboxRepoId: NewId(), MemberIds: []Id{olga, dana}}, refused: true},
			{name: "olga's group in dana's mailbox", device: olgas, args: MailCreateAddressArgs{LocalPart: "sales", Kind: group, MailboxRepoId: danaMailbox, MemberIds: []Id{olga, dana}}, refused: true},
		} {
			lookup, err := one.device.config.CreateAddress(t.Context(), &one.args)
			if one.refused {
				if !errors.Is(err, ErrMailConfigNoGrant) {
					t.Errorf("%s: %s: %+v, %v", c.name, one.name, lookup, err)
				}
				continue
			}
			if err != nil || !lookup.Known || lookup.MailboxRepoId != one.args.MailboxRepoId {
				t.Errorf("%s: %s: %+v, %v", c.name, one.name, lookup, err)
			}
		}
		reader := device(olgaPhone)
		reader.sync(t)
		for address, mailbox := range map[string]Id{
			"dana@acme.root.example": danaMailbox, "olga@acme.root.example": olgaMailbox, "webmaster@acme.root.example": olgaMailbox,
			"support@acme.root.example": support, "sales@acme.root.example": {}, "boss@acme.root.example": {},
		} {
			if lookup := reader.resolve(t, address); lookup.Known != (mailbox != Id{}) || lookup.MailboxRepoId != mailbox {
				t.Errorf("%s: %s leads to %+v", c.name, address, lookup)
			}
		}
	}
}

// An address and a burner go on taking mail after the laptop that made them was removed (§15.8): the phone, and a
// colleague's device that starts later, find them, and the phone still changes them. The removed laptop makes no more.
func TestMailConfigAnAddressOutlivesTheDeviceThatMadeIt(t *testing.T) {
	world := newAclCompileWorld("a removed laptop")
	world.authFeatures = AuthFeatureMailRules
	member, colleague := world.member("dana@team.example", bridge.MemberRole_MEMBER_ROLE_OWNER), world.member("amir@team.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop, phone, other := world.device("dana laptop", member), world.device("dana phone", member), world.device("amir laptop", colleague)
	mailbox := world.repo("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, member)
	repo := newMailConfigTestRepo()
	repo.commit(testMailConfigAddressPath(t, "dana@acme.root.example"), laptop, testMailConfigAddressBytes(t, protocol.MailAddressKind_MAIL_ADDRESS_ID, mailbox, laptop))
	repo.commit(testMailConfigBurnerPath(t, "otter-4821"), laptop, testMailConfigBurnerBytes(t, mailbox, protocol.MailBurnerState_MAIL_BURNER_LIVE))
	for _, row := range world.sidecars {
		if Id(row.SidecarId) == laptop {
			row.RevokedAt = world.position + 1
		}
	}
	device := func(sidecarId Id) *mailConfigTestDevice {
		device := newMailConfigTestDevice(t, repo, nil, sidecarId, func(args *MailConfigArgs) {
			args.Authority = &MailConfigAclAuthority{Engine: testAclMailEngine(t, world, sidecarId)}
			args.Clock = fixedClock{at: aclTestNow}
		})
		device.sync(t)
		return device
	}
	for _, sidecarId := range []Id{phone, other} {
		reader := device(sidecarId)
		for _, address := range []string{"dana@acme.root.example", "shop@otter-4821.acme.root.example"} {
			if lookup := reader.resolve(t, address); !lookup.Known || lookup.MailboxRepoId != mailbox || lookup.CreatorSidecarId != laptop {
				t.Errorf("%s after the laptop was removed: %+v", address, lookup)
			}
		}
	}
	if _, err := device(laptop).config.CreateAddress(t.Context(), &MailCreateAddressArgs{
		LocalPart: "later", Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, MailboxRepoId: mailbox,
	}); !errors.Is(err, ErrMailConfigNoGrant) {
		t.Errorf("the removed laptop makes an address: %v", err)
	}
}
