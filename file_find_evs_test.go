//go:build !ios_extension && !sidecar_http

package sidecar

// A find over the names of evs repos, held, moved and read again (file_find_evs.go).

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network's configuration that changes under a reader: each move is a newer state on the same chain, and a repo row
// set here is the one it then holds.
type fileNamesTestConfig struct {
	*evsTestConfig

	stateLock sync.Mutex
	moveCount int
	row       *protocol.AclRepo
}

// Moves the configuration on, with row as the repo's from now on.
func (self *fileNamesTestConfig) move(row *protocol.AclRepo) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.moveCount += 1
	self.row = row
}

// The pin, its chain new with each move.
func (self *fileNamesTestConfig) Pin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin := self.evsTestConfig.Pin()
	if self.moveCount != 0 {
		pin.Chain = evsTestBytes(fmt.Sprintf("auth chain %d", self.moveCount), 32)
	}
	return pin
}

// The row set by the last move, or the network's own.
func (self *fileNamesTestConfig) Repo(repoId Id) *protocol.AclRepo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.row != nil {
		return self.row
	}
	return self.evsTestConfig.Repo(repoId)
}

var fileNamesTestNotes = []string{"notes/123.md", "notes/plan.md"}

// A repo with two notes, the configuration its reader follows, and what happens as each of the reader's reads arrives. The reader
// has read no names yet.
func newFileNamesTestReader(t *testing.T) (*evsTestWriter, *fileNamesTestConfig, func(onRead func(count int, fresh bool))) {
	t.Helper()
	writer := newEvsTestWriter(t)
	config := &fileNamesTestConfig{evsTestConfig: writer.world.config}
	writer.test.client.args.Config = func() GkmAuthView { return config }
	for _, name := range fileNamesTestNotes {
		if _, err := writer.write(t, name, []byte("one\n")); err != nil {
			t.Fatal(err)
		}
	}
	return writer, config, func(onRead func(count int, fresh bool)) {
		readCount := 0
		beforeRead := func(read *protocol.EvsReadRequest) {
			readCount += 1
			onRead(readCount, read.GetFresh())
		}
		if onRead == nil {
			beforeRead = nil
		}
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.beforeRead = beforeRead
	}
}

// The paths of the files among names, sorted, with the folders left out.
func fileNamesTestPaths(names *FileNames) []string {
	paths := []string{}
	for _, file := range names.Files {
		if file.Kind == "file" {
			paths = append(paths, file.Path)
		}
	}
	slices.Sort(paths)
	return paths
}

// How many reads one undisturbed names read of the fixture makes, and how many of them ask for the ref's newest head.
func fileNamesTestReadCounts(t *testing.T) (int, int) {
	t.Helper()
	writer, _, watch := newFileNamesTestReader(t)
	reads, freshReads := 0, 0
	watch(func(count int, fresh bool) {
		reads = count
		if fresh {
			freshReads += 1
		}
	})
	names, err := writer.repo.FileNames(t.Context(), nil, false)
	if err != nil || reads == 0 || freshReads == 0 || !slices.Equal(fileNamesTestPaths(names), fileNamesTestNotes) {
		t.Fatalf("undisturbed, %d reads, %d fresh: %+v, %v", reads, freshReads, names, err)
	}
	return reads, freshReads
}

// FILE-9. A colleague's new device moves the network's policy after a phone read a repo's names, and then the phone goes
// offline: a find still answers from what it holds. It holds nothing it may not read now.
func TestHeldFileNamesOutliveAMoveOfThePolicy(t *testing.T) {
	writer, config, _ := newFileNamesTestReader(t)
	if names, err := writer.repo.FileNames(t.Context(), nil, false); err != nil || !slices.Equal(fileNamesTestPaths(names), fileNamesTestNotes) {
		t.Fatalf("online %+v, %v", names, err)
	}
	held := func() []string {
		t.Helper()
		names, err := writer.repo.HeldFileNames(t.Context(), nil)
		if err != nil || names.OfflineSince == "" {
			t.Fatalf("offline %+v, %v", names, err)
		}
		return fileNamesTestPaths(names)
	}
	config.move(nil)
	if paths := held(); !slices.Equal(paths, fileNamesTestNotes) {
		t.Errorf("after the policy moved the device holds %v", paths)
	}

	ruled := proto.Clone(config.Repo(writer.world.repoId)).(*protocol.AclRepo)
	ruled.PrefixRules = []*protocol.AclRepoPrefixRulesRow{{}}
	config.move(ruled)
	if paths := held(); len(paths) != 0 {
		t.Errorf("under a prefix's own rules the device still shows %v", paths)
	}

	config.move(nil)
	func() {
		config.evsTestConfig.stateLock.Lock()
		defer config.evsTestConfig.stateLock.Unlock()
		config.evsTestConfig.readers = nil
	}()
	if paths := held(); len(paths) != 0 {
		t.Errorf("a device that no longer reads the repo still shows %v", paths)
	}
}

// FILE-9, OPEN-1. Another device changes the network's configuration at any moment of a names read, the first one or
// one that has the names in hand: a tap on a link still finds its file.
func TestFileNamesReadAgainWhenThePolicyMoved(t *testing.T) {
	total, _ := fileNamesTestReadCounts(t)
	for at := 1; at <= total; at += 1 {
		writer, config, watch := newFileNamesTestReader(t)
		for _, moment := range []int{at, 1} {
			reads := 0
			watch(func(count int, fresh bool) {
				reads = count
				if count == moment {
					config.move(nil)
				}
			})
			names, err := writer.repo.FileNames(t.Context(), nil, false)
			if err != nil || names.Coverage != "" || !slices.Equal(fileNamesTestPaths(names), fileNamesTestNotes) || reads <= moment {
				t.Fatalf("the policy moved at read %d of %d: %d reads, %+v, %v", moment, total, reads, names, err)
			}
		}
	}
}

// FILE-9, OPEN-1. Another device pushes to the repo at any moment of a names read.
func TestFileNamesReadAgainWhenTheHeadMoved(t *testing.T) {
	total, _ := fileNamesTestReadCounts(t)
	for at := 1; at <= total; at += 1 {
		writer, _, watch := newFileNamesTestReader(t)
		other := writer.otherWriter(t, "another device")
		pushed := false
		watch(func(count int, fresh bool) {
			if pushed || count != at {
				return
			}
			pushed = true
			if _, err := other.write(t, "notes/pushed.md", []byte("two\n")); err != nil {
				t.Error(err)
			}
		})
		names, err := writer.repo.FileNames(t.Context(), nil, false)
		if err != nil || !pushed || names.Coverage != "" {
			t.Fatalf("a push at read %d of %d: %+v, %v", at, total, names, err)
		}
		for _, note := range fileNamesTestNotes {
			if !slices.Contains(fileNamesTestPaths(names), note) {
				t.Errorf("a push at read %d of %d lost %s: %+v", at, total, note, names)
			}
		}
	}
}

// A policy that takes a prefix from its readers while the names are read is the one the answer follows: what was read
// under the policy before it is not told.
func TestFileNamesReadAgainFollowTheNewPolicy(t *testing.T) {
	total, _ := fileNamesTestReadCounts(t)
	for at := 1; at <= total; at += 1 {
		writer, config, watch := newFileNamesTestReader(t)
		row := proto.CloneOf(config.evsTestConfig.Repo(writer.world.repoId))
		row.PrefixRules = append(row.PrefixRules, &protocol.AclRepoPrefixRulesRow{At: 2, Signer: writer.world.signer.sidecarId.Bytes()})
		watch(func(count int, fresh bool) {
			if count == at {
				config.move(row)
			}
		})
		names, err := writer.repo.FileNames(t.Context(), nil, false)
		if err != nil || names.Coverage == "" || len(names.Files) != 0 {
			t.Fatalf("a rule took a prefix at read %d of %d: %+v, %v", at, total, names, err)
		}
	}
}

// A policy that moves under every reading ends in the refusal, after as many readings as the setting allows.
func TestFileNamesReadAgainIsBounded(t *testing.T) {
	_, fresh := fileNamesTestReadCounts(t)
	for _, restartCount := range []int{0, 2} {
		writer, config, watch := newFileNamesTestReader(t)
		writer.test.client.settings.ReadReplacedRestartCount = restartCount
		freshReads := 0
		watch(func(count int, fresh bool) {
			if fresh {
				freshReads += 1
			}
			config.move(nil)
		})
		names, err := writer.repo.FileNames(t.Context(), nil, false)
		if names != nil || !errors.Is(err, ErrEvsIndexExcluded) || freshReads != fresh*(restartCount+1) {
			t.Errorf("with %d readings again, %d heads read: %+v, %v", restartCount, freshReads, names, err)
		}
	}
}

// A transport whose every dial is refused, as with no way out to the network.
type fileNamesTestUnplugged struct{}

func (self fileNamesTestUnplugged) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
}

// FILE-8, FILE-9. A find while nothing reaches the hosted store, or its front says it is down, answers from the names
// this device holds and says since when, as it does while another device that holds the store is away. What the store
// itself refuses is told.
func TestFileNamesAreTheHeldOnesWhileTheStoreIsAway(t *testing.T) {
	answers := func(status int) http.RoundTripper {
		return &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { writer.WriteHeader(status) })}
	}
	for _, c := range []struct {
		name      string
		transport http.RoundTripper
		held      bool
	}{
		{name: "nothing reaches it", transport: fileNamesTestUnplugged{}, held: true},
		{name: "its front has no store behind it", transport: answers(http.StatusBadGateway), held: true},
		{name: "it refuses the read", transport: answers(http.StatusForbidden)},
	} {
		writer, _, _ := newFileNamesTestReader(t)
		if names, err := writer.repo.FileNames(t.Context(), nil, false); err != nil || names.OfflineSince != "" || !slices.Equal(fileNamesTestPaths(names), fileNamesTestNotes) {
			t.Fatalf("online %+v, %v", names, err)
		}
		writer.test.client.http.transport = wrapSidecarApiTransport(c.transport)
		names, err := writer.repo.FileNames(t.Context(), nil, false)
		switch {
		case !c.held:
			if refusal, ok := EvsErrorOf(err); !ok || refusal.Status != http.StatusForbidden {
				t.Errorf("%s: %+v, %v", c.name, names, err)
			}
		case err != nil || names.OfflineSince == "" || !slices.Equal(fileNamesTestPaths(names), fileNamesTestNotes):
			t.Errorf("%s: %+v, %v", c.name, names, err)
		}
	}
}

// FILE-8. A find says which hosts it did not search by the names their person gave them: a device attached by its id is
// called what the network's config calls it, and one it names nowhere keeps its id.
func TestFileHostsAreCalledByTheirNames(t *testing.T) {
	world := newTestBridgeCompileNet(t)
	world.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: world.peer.sidecarId.Bytes(), Name: "studio"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(world.log)
	base := world.log.State().Base()
	held := configClientLocalHead{version: base.GetConfigVersion(), head: world.view().Head()}
	copy(held.chain[:], base.GetConfigHeadSha256())
	client.localHead.Store(&held)

	device, unnamedId := &Sidecar{}, NewId()
	device.authorities.authority = &ConfigAuthority{client: client}
	device.setIdentity(nil, &SidecarIdentity{SidecarId: NewId()})
	own := device.Identity().SidecarId
	device.editors().hostDevices = map[string]Id{
		"device:" + world.peer.sidecarId.String(): own, "device:" + unnamedId.String(): own, "enclave:build1": own, "device:" + NewId().String(): NewId(),
	}
	want := []string{"build1", "studio", unnamedId.String()}
	slices.Sort(want)
	if hosts := device.fileHosts(); !slices.Equal(hosts, want) {
		t.Errorf("the find says it did not search %q, want %q", hosts, want)
	}
}
