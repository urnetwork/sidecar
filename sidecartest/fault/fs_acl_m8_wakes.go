//go:build !ios_extension && !js

// ACL-M8-01's wakes (fs_acl_m8.go has its other schedule), on the builds that have a phone's part of the directory's
// notices (directory_notice_phone.go).
//
// FS-85's acl wakes, a T2 clause RunClause runs beside RECORD-M8-01's registered wakes case (fs100_wake_test.go, which
// holds a woken phone's reads and the requester's receipt on fixtures of the state): which phones a request's notice
// wakes is which phones lease its target's notice prefix, and each phone computes that from its own state now
// (§16.11's notify row, directory_notice.go's approverPrefixes), here the admission world's real one through
// sidecar.NewDirectoryAuthView, so ACL's approver resolution decides who is woken. In a Team network on Team's starting
// document, with m's general repo notes, whose admins are m's first device and m's phone, and m's vault, four phones
// resync over T4's phone surrogate (sidecartest.FakeDirectoryPhone): m's phone, the Owner's and the Admin's, each a
// consented device of its member, and m's tablet, which the Owner admitted and m has not confirmed. m's phone alone
// leases notes' and the vault's prefixes, so b's requests to read each wake it once and no other phone, the Owner's and
// the Admin's never, an owner-bound repo's requests being its owner's consented devices' alone (owner decision 126); m's
// OwnerConfirm of the tablet gives it the vault's prefix at its next resync, and the next vault request wakes both; the
// removal of m's phone as notes' admin releases its notes prefix, and the next notes request wakes no phone. Each wake
// is the directory's evs class at the push sequence its notice's commit raised, at that commit plus at most §11.15's
// p99 for a hint to an online subscriber (AclM8Settings.HintWithin), naming nothing (WK4). On T2's fake clock a wake
// comes at its commit, so the bound proves delivery, never time; real time is T3's and T4's.
//
// The clause writes each requester's notice as §16.11's filing writes it once the request's entry lands, by path CAS
// from absent at the requester's tip. The entry itself, and what a woken phone reads at its wake, are RECORD's
// (fs85_test.go, fs100_wake_test.go): no RecordAuthView reads the real state yet and sidecartest.FakeRecordAuth's pins
// are its own, so the entry is not written here, and a woken phone's resync finds none and shows no request.

package fault

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Registered here, beside the build its builder is in; RECORD-M8-01's wakes case is registered on its own.
var registeredPhoneClauses = []*ClauseRegistration{
	RegisterClause("FS-85", "wakes", "acl wakes", Fs85AclWakes),
}

// One phone of FS-85's acl wakes: its device, its surrogate at evs, its directory client's phone part, and the wakes
// the schedule has counted for it.
type aclM8Phone struct {
	name      string
	device    *sidecartest.AdmissionDevice
	surrogate *sidecartest.FakeDirectoryPhone
	notices   *sidecar.DirectoryPhoneNotices
	wakes     int
}

// What FS-85's acl wakes build: the Team world, the directory's evs as the phones and the requester reach it, and the
// phones, in name order.
type aclM8WakeWorld struct {
	*aclM6World
	settings *AclM8Settings
	streams  *sidecartest.FakeRecordStreams
	cards    *sidecartest.FakeDirectoryCards
	phones   []*aclM8Phone
}

// The phones FS-85's acl wakes resync, in name order: each a device of its member, admitted by that member's first
// device but the tablet, which the Owner admitted.
var aclM8PhoneNames = []string{"admin phone", "m phone", "m tablet", "owner phone"}

// FS-85's acl wakes (§22.8; §16.11's notify row, D-SDK-28, owner decision 126, WK4); see the file header.
func Fs85AclWakes(net *Net) *Schedule {
	return Fs85AclWakesWith(nil)(net)
}

// FS-85's acl wakes on settings, nil for the defaults.
func Fs85AclWakesWith(settings *AclM8Settings) Builder {
	return func(net *Net) *Schedule {
		if settings == nil {
			settings = DefaultAclM8Settings()
		}
		world := &aclM8WakeWorld{aclM6World: newAclM6World(), settings: settings}
		schedule := world.schedule("FS-85 acl wakes",
			world.startWithEvs(),
			world.do("phones", world.openPhones),
			world.do("bFirst", func(net *sidecartest.AdmissionNet) error {
				return world.request(net, "notes", "notes", []string{"m first", "m phone"}, "m phone")
			}),
			world.do("bFirst", func(net *sidecartest.AdmissionNet) error {
				return world.request(net, "vault", "vault", []string{"m first", "m phone"}, "m phone")
			}),
			world.do("mFirst", world.confirmTablet),
			world.do("bFirst", func(net *sidecartest.AdmissionNet) error {
				return world.request(net, "vault again", "vault", []string{"m first", "m phone", "m tablet"}, "m phone", "m tablet")
			}),
			world.do("mFirst", world.removePhoneAdmin),
			world.do("bFirst", func(net *sidecartest.AdmissionNet) error {
				return world.request(net, "notes again", "notes", []string{"m first"})
			}),
			world.do("phones", world.closePhones),
		)
		schedule.Check = append(schedule.Check, NewInvariant("WK4/acl-wakes", func(ctx context.Context, oracle *Oracle) error {
			return world.wakesNameNothing()
		}))
		return schedule
	}
}

// The first step: the directory's evs made first, so the world creates the directory under its id, then
// startRepos's Team world: m's phone, which m's first device admitted, m's tablet, which the Owner admitted, m's
// ephemeral, notes, whose admins are m's first device and its phone, and m's vault.
func (self *aclM8WakeWorld) startWithEvs() *Step {
	world := self
	repos := self.startRepos()
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		world.streams = sidecartest.NewFakeRecordStreams(net.Clock(), nil, nil)
		directoryId, err := world.streams.NewRepo(ctx)
		if err != nil {
			return err
		}
		world.cards = sidecartest.NewFakeDirectoryCards(world.streams, nil)
		world.directoryId = directoryId
		return repos.Action(ctx, net)
	}}
}

// The Owner's and the Admin's phones admitted by their members' first devices; every sidecar's scopes on the
// directory at evs as its rights there give them; and each phone's directory client, its phone part bound over its
// surrogate, reading the admission world's state now. Resynced, m's phone alone leases notes' and the vault's prefixes.
func (self *aclM8WakeWorld) openPhones(net *sidecartest.AdmissionNet) error {
	for _, name := range []string{"owner", "admin"} {
		first := self.devices[name+" first"]
		phone := net.Device(name+" phone", first.MemberId)
		net.AdmitDevice(first, phone, 0)
		self.devices[name+" phone"] = phone
	}
	net.Fold(true)
	acl, err := net.State().Acl()
	if err != nil {
		return err
	}
	now := net.Clock().Now()
	for name, device := range self.devices {
		rights := acl.EvsAccess(sidecar.AclSidecarSubject(device.SidecarId), self.directoryId, sidecar.AclTokenAudienceEvs, now).Rights
		scope := sidecartest.RecordStreamsScope{Read: rights.Has(sidecar.AclEvsRead), Write: rights.Has(sidecar.AclEvsWrite)}
		if err := self.streams.Grant(self.directoryId, device.SidecarId, scope); err != nil {
			return fmt.Errorf("%s's directory scope: %w", name, err)
		}
	}
	for _, name := range aclM8PhoneNames {
		device := self.devices[name]
		store, err := sidecartest.NewFakeStore().Root().Directory("directory", "search")
		if err != nil {
			return err
		}
		surrogate := sidecartest.NewFakeDirectoryPhone(self.cards, device.SidecarId, nil)
		client, err := sidecar.NewDirectoryClient(&sidecar.DirectoryClientArgs{
			SidecarId: device.SidecarId,
			Store:     store,
			Cards:     surrogate,
			Auth:      func() sidecar.DirectoryAuthView { return sidecar.NewDirectoryAuthView(net.State()) },
			Clock:     net.Clock(),
			Settings:  sidecar.DefaultSidecarSettings().Directory,
			NetworkId: net.NetworkId(),
		})
		if err != nil {
			return err
		}
		notices, err := client.BindPhoneNotices(nil)
		if err != nil {
			return fmt.Errorf("%s's phone part: %w", name, err)
		}
		self.phones = append(self.phones, &aclM8Phone{name: name, device: device, surrogate: surrogate, notices: notices})
	}
	return self.expectLeases(net, map[string][]string{"m phone": {"notes", "vault"}})
}

// Each phone resynced, its leases at evs: fails unless each holds a live lease of one holder on exactly the notice
// prefixes of the repos named for it.
func (self *aclM8WakeWorld) expectLeases(net *sidecartest.AdmissionNet, leased map[string][]string) error {
	for _, phone := range self.phones {
		if _, err := phone.notices.Resync(net.Context()); err != nil {
			return fmt.Errorf("%s's resync: %w", phone.name, err)
		}
		prefixes := []string{}
		for _, lease := range phone.surrogate.Leases() {
			if !lease.Live || lease.Holders != 1 || lease.RepoId != self.directoryId {
				return fmt.Errorf("%s's lease %+v", phone.name, lease)
			}
			prefixes = append(prefixes, lease.Prefix)
		}
		want := []string{}
		for _, repo := range leased[phone.name] {
			prefix, err := sidecar.DirectoryNoticePrefix(&protocol.RequestTarget{RepoId: self.ids[repo]})
			if err != nil {
				return err
			}
			want = append(want, prefix)
		}
		slices.Sort(prefixes)
		slices.Sort(want)
		if !slices.Equal(prefixes, want) {
			return fmt.Errorf("%s leases %v, want %v", phone.name, prefixes, want)
		}
	}
	return nil
}

// b's request to read the repo named, its deciders exactly those named at every reader, and its notice written: each
// phone named is woken once by it, the rest not at all.
func (self *aclM8WakeWorld) request(net *sidecartest.AdmissionNet, name string, repo string, deciders []string, woken ...string) error {
	request := self.repoRequest(net, name, self.devices["b first"], sidecar.Id(self.ids[repo]), protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		net.Clock().Now().Add(2*time.Hour).UnixMilli())
	if err := self.expectDeciders(net, request, self.cast(), deciders...); err != nil {
		return err
	}
	committedAt, sequence, err := self.writeNotice(net, request)
	if err != nil {
		return err
	}
	return self.expectWoken(committedAt, sequence, woken...)
}

// The requester's pending notice of request, as §16.11's filing writes it once the request's entry lands: at
// q/<h>/<tgt>/<rid>, by path CAS from absent, at the requester's tip, naming the request, its requester and the entry's
// seq, never an approver. When it committed, and the directory's push sequence its commit raised.
func (self *aclM8WakeWorld) writeNotice(net *sidecartest.AdmissionNet, request *aclM6Request) (time.Time, uint64, error) {
	requestId := sidecar.Id(request.request.GetRequestId())
	path, err := sidecar.DirectoryNoticePath(request.request.GetTarget(), requestId)
	if err != nil {
		return time.Time{}, 0, err
	}
	notice := &protocol.DirectoryNotice{
		RequestId:          requestId.Bytes(),
		RequesterSidecarId: request.requester.Bytes(),
		EntrySeq:           1,
		NotAfterMillis:     request.request.GetNotAfterMillis(),
		State:              uint32(sidecar.DirectoryNoticeStatePending),
	}
	if err := sidecar.DirectoryCheckNotice(notice); err != nil {
		return time.Time{}, 0, err
	}
	content, err := protoMarshal(notice)
	if err != nil {
		return time.Time{}, 0, err
	}
	committedAt := net.Clock().Now()
	if _, err := self.cards.For(request.requester).PutCard(net.Context(), self.directoryId, &sidecar.DirectoryCardWrite{
		PushId: net.Id("notice push " + request.name), Path: path, Content: content, AuthPin: net.Tip(),
	}); err != nil {
		return time.Time{}, 0, fmt.Errorf("%s's notice: %w", request.name, err)
	}
	sequence, err := self.streams.PushSequence(self.directoryId)
	if err != nil {
		return time.Time{}, 0, err
	}
	return committedAt, sequence.Sequence, nil
}

// Fails unless each phone has taken exactly the wakes counted for it, those woken one more, each such wake the
// directory's evs class at the sequence its notice's commit raised and within HintWithin of that commit.
func (self *aclM8WakeWorld) expectWoken(committedAt time.Time, sequence uint64, woken ...string) error {
	for _, phone := range self.phones {
		wasWoken := slices.Contains(woken, phone.name)
		if wasWoken {
			phone.wakes += 1
		}
		wakes := phone.surrogate.Wakes()
		if len(wakes) != phone.wakes {
			return fmt.Errorf("%s took %d wakes, want %d", phone.name, len(wakes), phone.wakes)
		}
		if !wasWoken {
			continue
		}
		wake := wakes[len(wakes)-1]
		if wake.Payload.TopicClass != "evs" || wake.Payload.Version != sequence {
			return fmt.Errorf("%s's wake carries %s at %d, want evs at the notice's %d", phone.name, wake.Payload.TopicClass, wake.Payload.Version, sequence)
		}
		if wake.At.Before(committedAt) || committedAt.Add(self.settings.HintWithin).Before(wake.At) {
			return fmt.Errorf("%s woke %s after its notice's commit, past %s", phone.name, wake.At.Sub(committedAt), self.settings.HintWithin)
		}
	}
	return nil
}

// m's OwnerConfirm of its tablet: the tablet decides m's vault's requests at every reader, and at its next resync
// leases the vault's prefix, never notes', of which it is no admin.
func (self *aclM8WakeWorld) confirmTablet(net *sidecartest.AdmissionNet) error {
	mFirst, tablet := self.devices["m first"], self.devices["m tablet"]
	net.MustLand(net.Sign(mFirst, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.OwnerConfirm(tablet)))
	if err := self.expectDeciders(net, self.requests[1], self.cast(), "m first", "m phone", "m tablet"); err != nil {
		return err
	}
	return self.expectLeases(net, map[string][]string{"m phone": {"notes", "vault"}, "m tablet": {"vault"}})
}

// m's first device removes m's phone as notes' admin: notes' requests are its first device's alone at every reader,
// and m's phone's next resync releases notes' prefix.
func (self *aclM8WakeWorld) removePhoneAdmin(net *sidecartest.AdmissionNet) error {
	mFirst, phone, notes := self.devices["m first"], self.devices["m phone"], sidecar.Id(self.ids["notes"])
	net.MustLand(net.Sign(mFirst, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.Header(), RepoId: notes.Bytes(), SidecarId: phone.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
	}))
	if err := self.expectDeciders(net, self.requests[0], self.cast(), "m first"); err != nil {
		return err
	}
	return self.expectLeases(net, map[string][]string{"m phone": {"vault"}, "m tablet": {"vault"}})
}

// The phones' parts close, as each app's process ends.
func (self *aclM8WakeWorld) closePhones(net *sidecartest.AdmissionNet) error {
	for _, phone := range self.phones {
		phone.notices.Close()
	}
	return nil
}

// WK4 at every phone (§18.7; owner decision 88): each wake APNs' body of the evs class and a version alone, naming no
// directory, repo, device or request.
func (self *aclM8WakeWorld) wakesNameNothing() error {
	ids := []sidecar.Id{self.directoryId}
	for _, id := range self.ids {
		if len(id) == len(sidecar.Id{}) {
			ids = append(ids, sidecar.Id(id))
		}
	}
	for _, device := range self.devices {
		ids = append(ids, device.SidecarId, device.MemberId)
	}
	for _, request := range self.requests {
		ids = append(ids, sidecar.Id(request.request.GetRequestId()))
	}
	for _, phone := range self.phones {
		for _, wake := range phone.surrogate.Wakes() {
			body := fmt.Sprintf(`{"aps":{"content-available":1},"t":"evs","v":%d}`, wake.Payload.Version)
			if wake.Payload.TopicClass != "evs" || string(wake.Body) != body {
				return fmt.Errorf("%s's wake %q", phone.name, wake.Body)
			}
			text := strings.ToLower(string(wake.Body))
			for _, id := range ids {
				if id == (sidecar.Id{}) {
					continue
				}
				if strings.Contains(text, hex.EncodeToString(id.Bytes())) || strings.Contains(text, strings.ToLower(id.String())) {
					return fmt.Errorf("%s's wake names %s", phone.name, id)
				}
			}
		}
	}
	return nil
}
