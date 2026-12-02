//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The listeners repo's privacy capture on T2 (LSTN-M13-16; DESIGN-COMPUTE §26.11, §18's Privacy row's guard, DESIGN
// §22.7's guard; R-LSTN-7, IC-21): two devices of a network each write their list as the publisher writes it, the file
// BuildListenersList gives and MarshalListenersFile's bytes, a versionless s/<sidecar_id> in format 2, then a changed
// list over it, with sidecar.EvsClient devices against an evsservice.EvsEngine on the epoch world
// (evs_epoch_world_test.go). Canaries stand in each entry's words: a program's name, the person's label and a forward's
// target. Every request a device sent evs, its path and its body, every object of every cluster, every Redis value and
// every metric is scanned, and nothing is found, so evs holds the listeners kind, each file's writer, its padded size
// and its write times, and never an entry's words; and every family the run left on the stores is one a live row of
// metadata_list.yml names, so the kind adds none (§26.11's "No new metadata row"). The other device reads each list
// back whole, so the scan had the words to miss.
//
// On the desktop legs, as format 2's own capture.

package sidecartest

import (
	"bytes"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The person's labels on a device: one port's.
type listenersPrivacyLabels struct {
	port  uint16
	label *sidecar.ListenersLabel
}

// See sidecar.ListenersLabelSet.
func (self *listenersPrivacyLabels) Label(proto protocol.ListenersProtocol, port uint16) (*sidecar.ListenersLabel, bool) {
	if proto != protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP || port != self.port {
		return nil, false
	}
	return self.label, true
}

// See sidecar.ListenersLabelSet.
func (self *listenersPrivacyLabels) HidesPort(proto protocol.ListenersProtocol, port uint16) bool {
	return false
}

// See sidecar.ListenersLabelSet.
func (self *listenersPrivacyLabels) HidesDevice() bool {
	return false
}

// A device's list as its publisher builds it: two program's sockets, one labeled, and a forward to a client, each word a
// canary; the file's bytes as it writes them.
func listenersPrivacyFile(t *testing.T, world *epochWorld, device *epochDevice, capture *PrivacyCapture, round string, settings *sidecar.ListenersSettings) ([]byte, []string) {
	t.Helper()
	program := capture.CanaryText("listeners program " + device.label + round)
	labeled := capture.CanaryText("listeners labeled program " + device.label + round)
	label := capture.CanaryText("listeners label " + device.label + round)
	client := capture.CanaryText("listeners forward client " + device.label + round)
	socket := func(port uint16, name string) *sidecar.ListenersSocket {
		return &sidecar.ListenersSocket{
			Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Bind:     netip.MustParseAddr("0.0.0.0"),
			Port:     port,
			Inode:    uint64(port),
			Program:  name,
			Owner:    sidecar.ListenersOwnerProgram,
		}
	}
	list := sidecar.BuildListenersList(&sidecar.ListenersInputs{
		SidecarId: device.signer.SidecarId,
		Now:       world.clock.Now(),
		Dump: &sidecar.ListenersDump{
			Sockets:            []*sidecar.ListenersSocket{socket(5432, program), socket(3000, labeled), socket(15432, "ur")},
			EphemeralFirstPort: 32768,
			At:                 world.clock.Now(),
		},
		LocalAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.80")},
		Forwards: []*sidecar.ListenersForward{{
			Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port:     15432,
			Binds:    []netip.Addr{netip.MustParseAddr("0.0.0.0")},
			To:       client + ":5432",
		}},
		Labels: &listenersPrivacyLabels{port: 3000, label: &sidecar.ListenersLabel{Text: label}},
	}, settings)
	data, err := sidecar.MarshalListenersFile(list.File, settings)
	if err != nil {
		t.Fatal(err)
	}
	return data, []string{program, label, client}
}

func TestListenersRepoLeaksNothing(t *testing.T) {
	world := newVersionlessWorldOf(t, protocol.RepoKind_REPO_KIND_LISTENERS)
	capture := NewPrivacyCapture()
	var requestLock sync.Mutex
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		body := []byte{}
		if request.Body != nil {
			read, err := io.ReadAll(request.Body)
			if err != nil {
				return err
			}
			request.Body.Close()
			request.Body = io.NopCloser(bytes.NewReader(read))
			body = read
		}
		requestLock.Lock()
		defer requestLock.Unlock()
		capture.Add(PrivacyClassHandler, "request "+request.Method+" "+request.URL.RequestURI(), append([]byte(request.URL.RequestURI()+"\x00"), body...))
		return nil
	})
	settings := sidecar.DefaultListenersSettings()
	// two of the world's writers, each a device of the network writing its own list
	host := world.format2Device("w")
	laptop := world.format2Device("v")
	words := map[*epochDevice][]string{}
	for _, round := range []string{"", " changed"} {
		for _, device := range []*epochDevice{host, laptop} {
			data, deviceWords := listenersPrivacyFile(t, world, device, capture, round, settings)
			if _, err := device.writeSetting(sidecar.ListenersFilePath(device.signer.SidecarId), data, sidecar.EvsVersioningOff); err != nil {
				t.Fatalf("%s's list: %v", device.label, err)
			}
			words[device] = deviceWords
		}
	}
	world.setIntercept(nil)

	// each list reads back whole, so its words were there for the scan to miss
	for writer, reader := range map[*epochDevice]*epochDevice{host: laptop, laptop: host} {
		content := &bytes.Buffer{}
		if _, err := reader.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: sidecar.ListenersFilePath(writer.signer.SidecarId)}, content); err != nil {
			t.Fatalf("%s reading %s's list: %v", reader.label, writer.label, err)
		}
		file, err := sidecar.ParseListenersFile(content.Bytes(), writer.signer.SidecarId, settings)
		if err != nil {
			t.Fatalf("%s's list as %s reads it: %v", writer.label, reader.label, err)
		}
		found := map[string]bool{}
		for _, entry := range file.GetEntries() {
			found[entry.GetDesc()] = true
			found[entry.GetTo()] = true
		}
		for _, word := range words[writer] {
			if !found[word] && !found[word+":5432"] {
				t.Errorf("%s's list as %s reads it lacks %q: %v", writer.label, reader.label, word, file)
			}
		}
	}

	capture.AddSource(world.host.privacyItems)
	for _, class := range []PrivacyClass{PrivacyClassHandler, PrivacyClassObject, PrivacyClassRedis} {
		if capture.ItemCount(class) == 0 {
			t.Errorf("the scan read nothing of %s", class)
		}
	}
	for _, finding := range capture.Scan() {
		t.Errorf("%s", finding)
	}

	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	redisKeys := []string{}
	for key := range world.host.Redis.Dump() {
		redisKeys = append(redisKeys, key)
	}
	findings, err := guard.CheckStores(InspectContext(world.ctx), &SchemaGuardStores{Blobs: world.host.Blobs, RedisKeys: redisKeys})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Errorf("%s", finding)
	}
}
