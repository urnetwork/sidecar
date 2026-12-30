//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The device TestReseedNetworkSendsADevicesPart runs, seated by hand: its identity, its verified log's client, an api
// that answers each upload as told, and an evs that has lost the config repo this device mirrors whole.

package sidecar

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose network lost its site.
type ReseedNetworkTestDevice struct {
	Sidecar *Sidecar
	// How many versions the device's mirror of the config repo holds.
	MirrorVersion uint64

	evs *EvsClient

	stateLock sync.Mutex
	// api's next answers
	answer sidecarConfigReseedReply
	// each request in order: "upload" with its count of pushes for api's, a verb and the route's end for evs's, and
	// "reform"
	steps []string
	// what evs answers the place, 0 for 200
	placeStatus int
	// the versions evs took back since the loss
	version uint64
}

// The device sidecarId, following client's log, whose mirror holds the config repo's pushes.
func NewReseedNetworkTestDevice(t *testing.T, client *ConfigClient, sidecarId Id) *ReseedNetworkTestDevice {
	t.Helper()
	repoId, err := IdFromBytes(client.State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	world := newEvsTestWorldOf(t, repoId)
	world.push(&evsTestChange{path: "policy.json", content: []byte("{}")})
	world.push(&evsTestChange{path: "names.json", content: []byte("[]")})
	device := &ReseedNetworkTestDevice{}
	device.MirrorVersion, _ = world.head()
	// the evs of before the loss, which filled the mirror, and then the empty one
	lost := false
	evs := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if lost {
			device.serveEvs(writer, request)
			return
		}
		world.ServeHTTP(writer, request)
	})
	reader := evsTestReaderThrough(t, world, evs, newEvsTestStore(t), world.gkm, sidecarId)
	mirror, err := NewEvsMirror(reader.client, repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	lost = true
	device.evs = reader.client
	api := newTestSidecarApi(t, &scriptedApiTransport{answer: device.serveApi})
	device.Sidecar = &Sidecar{
		clock: client.clock, log: NewNoopLogger(), settings: validSidecarSettings(), sidecarApi: api,
		identity: &SidecarIdentity{NetworkId: client.State().NetworkId(), SidecarId: sidecarId, ClientId: evsTestId("client")},
	}
	device.Sidecar.authorities.authority = &ConfigAuthority{client: client}
	device.Sidecar.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	return device
}

// Answers the uploads from now on: the run adopted up to tip, 0 for a log that already resumed or has no run yet, and
// whether it is written back.
func (self *ReseedNetworkTestDevice) Answer(tip uint64, written bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = sidecarConfigReseedReply{Written: written}
	if tip != 0 {
		self.answer.Tip = &sidecarConfigPinReply{N: tip, Chain: evsTestBytes("adopted chain", 32)}
	}
}

// Answers every place with status from now on, 0 for 200.
func (self *ReseedNetworkTestDevice) AnswerPlace(status int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.placeStatus = status
}

// What api, evs and the re-form were asked since the last call, in order.
func (self *ReseedNetworkTestDevice) Steps() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	steps := slices.Clone(self.steps)
	self.steps = nil
	return steps
}

// The device's part, as origin's act.
func (self *ReseedNetworkTestDevice) Reseed(ctx context.Context, origin SidecarActOrigin) (*SidecarNetworkReseedResult, error) {
	return self.Sidecar.ReseedNetwork(ctx, &SidecarNetworkReseedArgs{
		IncidentId: evsTestId("incident"), Origin: origin, Evs: self.evs,
		ReformGroup: func(ctx context.Context, args *GkmReformArgs) (Id, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.steps = append(self.steps, "reform")
			return evsTestId("re-formed group"), nil
		},
	})
}

// api's side of a reseed: it takes the log's upload and its pushes, each step noted.
func (self *ReseedNetworkTestDevice) serveApi(request *http.Request, body []byte) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	upload := &sidecarConfigReseedWire{}
	if err := json.Unmarshal(body, upload); err != nil {
		return nil, err
	}
	step := "upload"
	if 0 < len(upload.ConfigPushes) {
		step = "upload with pushes"
		if uint64(len(upload.ConfigPushes)) != self.MirrorVersion {
			step = "upload with some of the pushes"
		}
	}
	self.steps = append(self.steps, step)
	raw, err := json.Marshal(self.answer)
	if err != nil {
		return nil, err
	}
	return syntheticResponse(request, http.StatusOK, string(raw), nil), nil
}

// evs's side of a reseed: the place and the pushes of the new repos, each step noted.
func (self *ReseedNetworkTestDevice) serveEvs(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	route := request.URL.Path[strings.LastIndex(request.URL.Path, "/")+1:]
	switch {
	case request.Method == http.MethodPut:
		self.steps = append(self.steps, "place")
		if self.placeStatus != 0 {
			writer.WriteHeader(self.placeStatus)
		}
	case route == "activate":
		self.steps = append(self.steps, "activate")
	case request.Method == http.MethodGet && (route == "refs" || route == "drops"):
		// a repo just placed again holds neither a ref nor a DROP
		self.steps = append(self.steps, route)
		reply := proto.Message(&protocol.EvsDropsReply{})
		if route == "refs" {
			reply = &protocol.EvsRefsReply{Format: 1, All: true}
		}
		body, err := proto.Marshal(reply)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Write(body)
	case route == "reseed":
		body, err := io.ReadAll(request.Body)
		call := &protocol.EvsReseedRequest{}
		if err != nil || proto.Unmarshal(body, call) != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if end := call.GetEnd(); end != nil {
			// all that the device holds of the ref is back, and evs says that nothing of it is lost
			self.steps = append(self.steps, "reseed end")
			if end.GetVersion() != self.version {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
		} else {
			self.steps = append(self.steps, "reseed")
			self.version += 1
		}
		reply, err := proto.Marshal(&protocol.EvsPushReply{Version: self.version})
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Write(reply)
	default:
		self.steps = append(self.steps, request.Method+" "+route)
		writer.WriteHeader(http.StatusNotFound)
	}
}

// The repo whose calls under ctx ask for the scope a restore grants, none where they ask for their own.
func EvsRestoreScopeForTest(ctx context.Context) Id {
	repoId, _ := ctx.Value(evsRestoreScopeKey{}).(Id)
	return repoId
}
