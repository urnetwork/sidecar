//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A start over retires one person's sidecar and in the end removes its files, in a network that several people share a
// device in: only the person whose it is starts over, and only they finish it (identity_member.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// The state directory's files as one durable step left them, which is what a process killed there leaves.
type startOverTestImage map[string][]byte

// This world's device, killed where image was taken and opened again for the network it names.
func (self *startOverTestWorld) reopenAt(t *testing.T, image startOverTestImage) *startOverTestWorld {
	t.Helper()
	backend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range image {
		osPath, err := backend.osPath(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(os.MkdirAll(filepath.Dir(osPath), 0o700), os.WriteFile(osPath, content, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	world := &startOverTestWorld{
		backend: &startOverTestBackend{osStoreBackend: backend}, keyStore: self.keyStore, api: self.api,
		oldSidecarId: self.oldSidecarId, retainedPath: self.retainedPath, sealedFile: self.sealedFile, otherFile: self.otherFile,
	}
	world.open(t, &world.api.networkId)
	return world
}

// Changes sidecar.json while nothing has it open, as another build wrote it.
func (self *startOverTestWorld) editDocument(t *testing.T, edit func(document *sidecarStateDocument)) *startOverTestWorld {
	t.Helper()
	self.close(t)
	image := startOverTestImage(backendSnapshot(t, self.backend))
	document, err := decodeStateDocument(image[stateJsonPath])
	if err != nil {
		t.Fatal(err)
	}
	edit(document)
	if image[stateJsonPath], err = document.encode(); err != nil {
		t.Fatal(err)
	}
	return self.reopenAt(t, image)
}

// A host's enrollment for owner's sign-in, which it names as memberId, zero where it does not say.
func (self *startOverTestWorld) enrollAs(owner testTokenOwner, memberId Id) (minted []Id, err error) {
	err = self.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{
		ParentClientId: NewId(),
		MemberId:       memberId,
		MintChild: func(context.Context, []byte) (*SidecarAuthClientResult, error) {
			clientId := NewId()
			minted = append(minted, clientId)
			return &SidecarAuthClientResult{
				ByClientJwt: owner.token(self.api.networkId, clientId), ClientId: clientId, AdminRefused: true, StrictExp: true,
			}, nil
		},
	})
	return minted, err
}

// Every way another member of the network could take over or end what is here is refused. No file changes, and no client
// minted for it stays.
func (self *startOverTestWorld) requireOtherMemberRefused(t *testing.T) {
	t.Helper()
	other := testTokenOwner{userId: NewId(), memberId: NewId()}
	before := backendSnapshot(t, self.backend)
	lost := startOverTestLost(self.sidecar.Status())
	waiting := startOverTestWaiting(self.sidecar.Status())

	// a pairing makes the new device of a network that waits for one, so there too it is refused for whose it is
	startOverErr, enrollErr, pairErr := ErrSidecarStartOverNothingLost, ErrSidecarOtherMember, ErrSidecarOtherMember
	if lost {
		startOverErr, enrollErr, pairErr = ErrSidecarOtherMember, ErrSidecarKeystoreLost, ErrSidecarKeystoreLost
	}
	_, err := self.sidecar.StartOverAsNewDevice(t.Context(), SidecarSignIn{MemberId: other.memberId, ClientId: NewId()}, SidecarActConfirmed, false)
	requireError(t, err, startOverErr)
	minted, err := self.enrollAs(other, other.memberId)
	requireError(t, err, enrollErr)
	if len(minted) != 0 {
		t.Error("another member's child was minted")
	}
	requireError(t, self.sidecar.Pair(t.Context(), other.token(self.api.networkId, NewId())), pairErr)
	if waiting {
		// one whose host does not say who it is, and an auth key, name their person only in the client they got
		minted, err := self.enrollAs(other, Id{})
		requireError(t, err, ErrSidecarOtherMember)
		self.api.stateLock.Lock()
		self.api.mint = func(clientId Id) string { return other.token(self.api.networkId, clientId) }
		self.api.stateLock.Unlock()
		requireError(t, self.enroll(), ErrSidecarOtherMember)
		self.api.stateLock.Lock()
		self.api.mint = nil
		minted = append(minted, self.api.clients[len(self.api.clients)-1])
		removed := slices.Clone(self.api.removed)
		self.api.stateLock.Unlock()
		for _, clientId := range minted {
			if !slices.Contains(removed, clientId) {
				t.Error("a client minted for another member stayed")
			}
		}
	}
	// a running generation writes files of its own
	if after := backendSnapshot(t, self.backend); (lost || waiting) && !maps.EqualFunc(before, after, bytes.Equal) {
		t.Error("another member's attempt changed a file")
	}
}

// The first member's phone stops after each step of a start over, and another member signs in next: they are refused, and
// every file of the first member's is still there. The first member then goes on from that step, and only once the new
// device stands do the old one's files go.
func TestStartOverStoppedAtAnyStepStaysItsPersons(t *testing.T) {
	world := newStartOverTestWorld(t)
	images := []startOverTestImage{}
	world.backend.afterStep = func() { images = append(images, backendSnapshot(t, world.backend)) }
	world.confirm(t)
	candidate := world.backend.afterStep
	world.backend.beforeReplacementRename.Store(&candidate)
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	newSidecarId := world.instance.Networks()[1].SidecarId
	world.close(t)

	networkId := world.api.networkId
	livePath, retainedPath := networkFilePath(networkId, startOverTestFilePath), world.retainedPath+"/"+startOverTestFilePath
	for _, step := range []struct {
		name string
		// what its image holds: the old record, the new device's or none; the old files' place; and whether a new keychain
		recorded Id
		oldPath  string
		keychain bool
		status   func(SidecarStatus) bool
	}{
		{name: "the receipt", recorded: world.oldSidecarId, oldPath: livePath, status: startOverTestLost},
		{name: "the move", recorded: world.oldSidecarId, oldPath: retainedPath, status: startOverTestLost},
		{name: "the record dropped", oldPath: retainedPath, status: startOverTestWaiting},
		{name: "the new device's keychain", oldPath: retainedPath, keychain: true, status: startOverTestWaiting},
		{name: "the new device recorded", recorded: newSidecarId, oldPath: retainedPath, keychain: true, status: atStatus(SidecarStateOffline, 1)},
	} {
		t.Log(step.name)
		func() {
			i := slices.IndexFunc(images, func(image startOverTestImage) bool {
				document, err := decodeStateDocument(image[stateJsonPath])
				if err != nil {
					t.Fatal(err)
				}
				recorded := Id{}
				for _, record := range document.NetworkRecords {
					if record.NetworkId == networkId {
						recorded = record.SidecarId
					}
				}
				return document.retainedNetworkIndex(networkId) >= 0 && recorded == step.recorded &&
					bytes.Equal(image[step.oldPath], world.sealedFile) && (image[keychainWrapPath(networkId)] != nil) == step.keychain
			})
			if i < 0 {
				t.Fatalf("no image of it among %d", len(images))
			}
			stopped := world.reopenAt(t, images[i])
			awaitSidecarStatus(t, stopped.sidecar, step.status)
			if enrollment := stopped.sidecar.Enrollment(); enrollment.MemberId != stopped.signIn().MemberId.String() {
				t.Fatalf("whose it is: %+v", enrollment)
			}
			stopped.requireOtherMemberRefused(t)
			if step.recorded == newSidecarId {
				// the new device stands, so the start over is done
				stopped.requireRemovedOnceAdmitted(t)
				return
			}
			if got := readBackend(t, stopped.backend, step.oldPath); !bytes.Equal(got, world.sealedFile) {
				t.Fatal("the old device's file changed")
			}
			pending := len(stopped.instance.PendingStartOverNetworks())
			if startOverTestLost(stopped.sidecar.Status()) {
				if pending != 0 || len(stopped.instance.Networks()) != 2 {
					t.Fatalf("%d networks wait before the old record went", pending)
				}
				stopped.confirm(t)
			} else if pending != 1 {
				t.Fatalf("%d networks wait for a new device", pending)
			}
			if err := stopped.enroll(); err != nil {
				t.Fatal(err)
			}
			awaitSidecarStatus(t, stopped.sidecar, atStatus(SidecarStateOffline, 1))
			if stopped.sidecar.Identity().SidecarId == world.oldSidecarId {
				t.Fatal("the old device came back")
			}
			stopped.requireRemovedOnceAdmitted(t)
		}()
	}
}

// A sidecar whose record names nobody, as an older build wrote it, starts over only for the sign-in whose own client it was
// enrolled under. From then on it names that person.
func TestStartOverOfAnUnnamedSidecarNeedsItsOwnClient(t *testing.T) {
	parentClientId, member, other := NewId(), NewId(), NewId()
	for name, c := range map[string]struct {
		recorded SidecarNetworkRecord
		signIn   SidecarSignIn
		own      bool
	}{
		"its own client":                    {recorded: SidecarNetworkRecord{Child: true, ParentClientId: parentClientId}, signIn: SidecarSignIn{MemberId: member, ClientId: parentClientId}, own: true},
		"its member, from another sign-in":  {recorded: SidecarNetworkRecord{Child: true, ParentClientId: parentClientId, MemberId: member}, signIn: SidecarSignIn{MemberId: member, ClientId: NewId()}, own: true},
		"another client":                    {recorded: SidecarNetworkRecord{Child: true, ParentClientId: parentClientId}, signIn: SidecarSignIn{MemberId: member, ClientId: NewId()}},
		"no client":                         {recorded: SidecarNetworkRecord{}, signIn: SidecarSignIn{MemberId: member}},
		"its own client, of nobody":         {recorded: SidecarNetworkRecord{Child: true, ParentClientId: parentClientId}, signIn: SidecarSignIn{ClientId: parentClientId}},
		"its own client, of another member": {recorded: SidecarNetworkRecord{Child: true, ParentClientId: parentClientId, MemberId: other}, signIn: SidecarSignIn{MemberId: member, ClientId: parentClientId}},
	} {
		t.Log(name)
		func() {
			world := newStartOverTestWorld(t)
			world = world.editDocument(t, func(document *sidecarStateDocument) {
				record := &document.NetworkRecords[slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
					return record.NetworkId == world.api.networkId
				})]
				record.Child, record.ParentClientId, record.MemberId = c.recorded.Child, c.recorded.ParentClientId, c.recorded.MemberId
			})
			awaitSidecarStatus(t, world.sidecar, startOverTestLost)
			before := backendSnapshot(t, world.backend)
			result, err := world.sidecar.StartOverAsNewDevice(t.Context(), c.signIn, SidecarActConfirmed, false)
			if !c.own {
				requireError(t, err, ErrSidecarOtherMember)
				requireSameBackend(t, before, world.backend)
				return
			}
			if err != nil || result.OldSidecarId != world.oldSidecarId {
				t.Fatalf("%+v, %v", result, err)
			}
			if enrollment := world.sidecar.Enrollment(); enrollment.Enrolled || enrollment.MemberId != member.String() {
				t.Fatalf("while it waits: %+v", enrollment)
			}
			world.requireOtherMemberRefused(t)
			if _, err := world.enrollAs(testTokenOwner{userId: NewId(), memberId: member}, member); err != nil {
				t.Fatal(err)
			}
			if enrollment := world.sidecar.Enrollment(); !enrollment.Enrolled || enrollment.MemberId != member.String() {
				t.Fatalf("the new device: %+v", enrollment)
			}
			// the run loop takes the new identity up
			awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
			world.requireRemovedOnceAdmitted(t)
		}()
	}
}

// A receipt that names nobody has no client left to prove a person: nobody finishes it, and its files stay.
func TestStartOverWithAnUnnamedReceiptIsNobodys(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	world = world.editDocument(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks[document.retainedNetworkIndex(world.api.networkId)].MemberId = Id{}
	})
	awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
	before := backendSnapshot(t, world.backend)
	requireError(t, world.enroll(), ErrSidecarOtherMember)
	requireSameBackend(t, before, world.backend)
	world.requireRetained(t)
}

// A tagged server's client is the network's and no person's: a team's names the owner of record, whom nobody signs in as,
// and it has no parent client. So nobody starts it over, and no new key of its tag goes on in its files.
func TestStartOverOfATaggedServerIsNobodys(t *testing.T) {
	for name, tagged := range map[string]testTokenOwner{
		"a team's":                {userId: NewId()},
		"one whose token is mute": {},
	} {
		world := newStartOverTestWorldOf(t, tagged.token)
		i := slices.IndexFunc(world.instance.Networks(), func(record SidecarNetworkRecord) bool { return record.NetworkId == world.api.networkId })
		record := world.instance.Networks()[i]
		if record.MemberId != tagged.userId || record.Child || record.ParentClientId != (Id{}) {
			t.Fatalf("%s: the record %+v", name, record)
		}
		before := backendSnapshot(t, world.backend)
		for _, signIn := range []SidecarSignIn{
			{MemberId: NewId(), ClientId: NewId()},
			{MemberId: NewId(), ClientId: record.ClientId},
			{MemberId: NewId()},
			{ClientId: record.ClientId},
			{},
		} {
			_, err := world.sidecar.StartOverAsNewDevice(t.Context(), signIn, SidecarActConfirmed, false)
			requireError(t, err, ErrSidecarOtherMember)
		}
		requireError(t, world.enroll(), ErrSidecarKeystoreLost)
		requireSameBackend(t, before, world.backend)
	}
}

// Two Sidecars of one process on one store.
type twoSidecarsTestWorld struct {
	*startOverTestWorld
	other *Sidecar
	// the clients minted for other
	minted []Id
}

func newTwoSidecarsTestWorld(t *testing.T) *twoSidecarsTestWorld {
	t.Helper()
	world := newStartOverTestWorld(t)
	two := &twoSidecarsTestWorld{startOverTestWorld: world, other: world.newSidecar(t, &world.api.networkId, world.api)}
	awaitSidecarStatus(t, two.other, startOverTestLost)
	return two
}

func (self *twoSidecarsTestWorld) startOver(t *testing.T, sidecar *Sidecar) error {
	_, err := sidecar.StartOverAsNewDevice(t.Context(), self.signIn(), SidecarActConfirmed, false)
	return err
}

// The other one enrolls the same person's new device, and whileMinting runs in the middle of it.
func (self *twoSidecarsTestWorld) enrollOther(t *testing.T, whileMinting func()) error {
	return self.other.Enroll(t.Context(), &SidecarEnrollCredential{
		ParentClientId: NewId(),
		MintChild: func(context.Context, []byte) (*SidecarAuthClientResult, error) {
			whileMinting()
			clientId := NewId()
			self.minted = append(self.minted, clientId)
			return &SidecarAuthClientResult{
				ByClientJwt: testPairChildToken(self.api.networkId, clientId, true), ClientId: clientId, AdminRefused: true, StrictExp: true,
			}, nil
		},
	})
}

func (self *twoSidecarsTestWorld) requireMintedRemoved(t *testing.T) {
	t.Helper()
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	for _, clientId := range self.minted {
		if !slices.Contains(self.api.removed, clientId) {
			t.Fatal("a refused enrollment's client stayed")
		}
	}
}

// Whether the network waits for its new device. The store holds that or the enrolled new device whole, as a process that
// opens it next reads it, and nothing between the two. This ends the world where the new device stands.
func (self *twoSidecarsTestWorld) requireWaitingOrEnrolled(t *testing.T) (waiting bool) {
	t.Helper()
	waiting = self.instance.startOverPending(self.api.networkId)
	if !waiting {
		// a running generation writes files of its own
		closeStartOverTestSidecar(t, self.other)
		self.close(t)
	}
	image := startOverTestImage(backendSnapshot(t, self.backend))
	next := self.reopenAt(t, image)
	if waiting {
		awaitSidecarStatus(t, next.sidecar, startOverTestWaiting)
		next.requireRetained(t)
		if image[keychainWrapPath(self.api.networkId)] != nil {
			t.Fatal("a new keychain beside a network that waits")
		}
		return waiting
	}
	awaitSidecarStatus(t, next.sidecar, atStatus(SidecarStateOffline, 1))
	record, ok := next.sidecar.networkRecordOf(self.api.networkId)
	if identity := next.sidecar.Identity(); !ok || identity.SidecarId == self.oldSidecarId || identity.SidecarId != record.SidecarId || identity.ClientId != record.ClientId {
		t.Fatalf("the new device %+v, recorded %+v", identity, record)
	}
	next.requireRemovedOnceAdmitted(t)
	return waiting
}

// Two Sidecars share the store, and one starts the network over while the other enrolls.
func TestTwoSidecarsStartOverAndEnroll(t *testing.T) {
	t.Log("an enrollment at each step of the start over")
	func() {
		two := newTwoSidecarsTestWorld(t)
		steps := 0
		two.backend.afterStep = func() {
			steps += 1
			// the old record still stands, so nothing is minted and nothing written
			requireError(t, two.enrollOther(t, func() { t.Error("a client was minted during a start over") }), ErrSidecarKeystoreLost)
		}
		two.confirm(t)
		two.backend.afterStep = nil
		if steps != 3 || !two.requireWaitingOrEnrolled(t) {
			t.Fatalf("%d steps", steps)
		}
		if err := two.enrollOther(t, func() {}); err != nil {
			t.Fatal(err)
		}
		if two.requireWaitingOrEnrolled(t) {
			t.Fatal("the network still waits")
		}
	}()

	t.Log("a start over in the middle of the enrollment")
	func() {
		two := newTwoSidecarsTestWorld(t)
		two.confirm(t)
		err := two.enrollOther(t, func() {
			before := backendSnapshot(t, two.backend)
			requireError(t, two.startOver(t, two.sidecar), ErrSidecarStartOverNothingLost)
			requireSameBackend(t, before, two.backend)
		})
		if err != nil || two.requireWaitingOrEnrolled(t) {
			t.Fatalf("the enrollment: %v", err)
		}
	}()

	t.Log("a start over by one that has not seen the new device")
	func() {
		two := newTwoSidecarsTestWorld(t)
		two.confirm(t)
		if err := two.enroll(); err != nil {
			t.Fatal(err)
		}
		requireError(t, two.startOver(t, two.other), ErrSidecarStartOverNothingLost)
		if two.requireWaitingOrEnrolled(t) {
			t.Fatal("the new device was started over")
		}
	}()

	t.Log("two enrollments after it")
	func() {
		two := newTwoSidecarsTestWorld(t)
		two.confirm(t)
		first := Id{}
		err := two.enrollOther(t, func() {
			if err := two.enroll(); err != nil {
				t.Error(err)
			}
			first = two.instance.Networks()[1].SidecarId
		})
		requireError(t, err, ErrSidecarEnrolled)
		two.requireMintedRemoved(t)
		if stands := two.instance.Networks()[1].SidecarId; stands != first || two.requireWaitingOrEnrolled(t) {
			t.Fatal("the second enrollment took the first one's place")
		}
	}()

	t.Log("both at once")
	func() {
		for range 8 {
			two := newTwoSidecarsTestWorld(t)
			begin, startedOver := make(chan struct{}), make(chan error, 1)
			go func() {
				<-begin
				startedOver <- two.startOver(t, two.sidecar)
			}()
			close(begin)
			enrollErr := two.enrollOther(t, func() {})
			if err := <-startedOver; err != nil {
				t.Fatal(err)
			}
			if waiting := two.requireWaitingOrEnrolled(t); waiting == (enrollErr == nil) {
				t.Fatalf("waiting %t after the enrollment answered %v", waiting, enrollErr)
			}
			if enrollErr != nil {
				if !errors.Is(enrollErr, ErrSidecarKeystoreLost) && !errors.Is(enrollErr, ErrSidecarStartOverPending) {
					t.Fatal(enrollErr)
				}
				two.requireMintedRemoved(t)
			}
		}
	}()
}

// A receipt with no replacement stands beside a record only for that record's own device.
func TestStateDocumentTakesAReceiptBesideItsOwnRecord(t *testing.T) {
	record := SidecarNetworkRecord{NetworkId: NewId(), ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId(), MemberId: NewId()}
	for name, c := range map[string]struct {
		receipt sidecarRetainedNetwork
		waits   bool
		refused bool
	}{
		"its own device":       {receipt: sidecarRetainedNetwork{NetworkId: record.NetworkId, OldSidecarId: record.SidecarId}},
		"another device":       {receipt: sidecarRetainedNetwork{NetworkId: record.NetworkId, OldSidecarId: NewId()}, refused: true},
		"a committed one":      {receipt: sidecarRetainedNetwork{NetworkId: record.NetworkId, OldSidecarId: NewId(), ReplacementCommitted: true}},
		"a network not listed": {receipt: sidecarRetainedNetwork{NetworkId: NewId(), OldSidecarId: NewId(), MemberId: NewId()}, waits: true},
	} {
		document := &sidecarStateDocument{
			Version: stateJsonVersion, InstanceId: NewId(),
			NetworkRecords: []SidecarNetworkRecord{record}, RetainedNetworks: []sidecarRetainedNetwork{c.receipt},
		}
		encoded, err := document.encode()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeStateDocument(encoded)
		if c.refused {
			requireError(t, err, ErrSidecarStoreFailed)
			continue
		}
		if err != nil || decoded.NetworkRecords[0] != record || !reflect.DeepEqual(decoded.RetainedNetworks[0], c.receipt) || decoded.awaitsNewDevice(c.receipt.NetworkId) != c.waits {
			t.Errorf("%s: %+v, %v", name, decoded, err)
		}
	}
}

// Each way to enroll names the person in sidecar.json, first and at the next generation, and while the keychain does not
// open that is whose the sidecar is.
func TestTheRecordNamesTheMemberWhileTheKeychainIsLocked(t *testing.T) {
	member := testTokenOwner{userId: NewId(), memberId: NewId()}
	for path, bind := range memberTestPaths {
		world := newTestEnrollWorld(t)
		for generation := range int64(2) {
			if err := bind(t.Context(), world, member); err != nil {
				t.Fatalf("%s, %d: %v", path, generation+1, err)
			}
			if record := world.instance.Networks()[0]; record.MemberId != member.memberId || record.Generation != generation+1 {
				t.Fatalf("%s: the record %+v", path, record)
			}
			if generation == 0 {
				world.platform.connected.Set(true)
				awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
				world.endGeneration(t)
			}
		}
		world.instance.Lock()
		if enrollment := world.sidecar.Enrollment(); !enrollment.Enrolled || enrollment.MemberId != member.memberId.String() {
			t.Fatalf("%s, locked: %+v", path, enrollment)
		}
	}
}
