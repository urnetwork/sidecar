//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A bridge for the tests with a real file and the desktops' engine (go_app_engine_test.go): the Go apps' test world
// with a phone, whose app ends with its screen, and a nas. The engine is a package that imports this one, so the tests
// stand outside.

package sidecar

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

type GoAppTestScene struct {
	world      *goAppTestWorld
	phone, nas *goAppTestDevice
}

// Answers one file for every build.
type goAppTestFileBuilder struct {
	goAppTestBuilder
	built *GoAppBuilt
}

func (self *goAppTestFileBuilder) BuildGoApp(ctx context.Context, run *GoAppBuildRun) (*GoAppBuilt, error) {
	return self.built, nil
}

// Both devices run files by engine, and the phone has built file.
func NewGoAppTestScene(t *testing.T, engine GoAppEngine, file []byte, modules []string) *GoAppTestScene {
	world := newGoAppTestWorld(t)
	builder := &goAppTestFileBuilder{built: &GoAppBuilt{File: file, GoVersion: "go1.27.1", Modules: modules}}
	scene := &GoAppTestScene{world: world,
		phone: world.addDevice("phone", &GoAppsHost{Engine: engine, Builder: builder, EndsWithApp: true}),
		nas:   world.addDevice("nas", &GoAppsHost{Engine: engine})}
	scene.phone.build(goAppTestSource, nil)
	return scene
}

// The person runs it on the phone and says yes to publishing its name to everybody.
func (self *GoAppTestScene) RunOnPhone() {
	self.phone.run()
	self.phone.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudiencePublic, DurationMillis: (24 * time.Hour).Milliseconds()})
	self.phone.decide("tls/443/api", ApprovalStatusApproved)
	self.phone.awaitState(GoAppStateRunning)
}

// Gives the phone one more repository, which its person calls name, with those files. The answer reads one of them.
func (self *GoAppTestScene) AddRepo(name string, pathContents map[string]string) func(path string) string {
	_, storage := self.phone.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, name)
	for path, content := range pathContents {
		storage.put(path, content, NewId(), &EvsPushProvenance{})
	}
	return func(path string) string {
		content, _ := storage.newest(path)
		return content
	}
}

// The person runs it on the phone, and it asks for nothing first.
func (self *GoAppTestScene) StartOnPhone() {
	self.phone.run()
}

// The person answers the question about a folder or a file, once it is asked by that name.
func (self *GoAppTestScene) AnswerFolder(name string, access string) {
	self.world.t.Helper()
	self.phone.answer(name, &GoAppAnswer{Access: access})
}

// Waits for its end on the phone, and answers what it printed.
func (self *GoAppTestScene) EndOnPhone(state string) string {
	t := self.world.t
	t.Helper()
	self.phone.awaitState(state)
	lines, _, err := self.phone.apps.Log(t.Context(), self.world.key, nil, "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, line := range lines {
		if !line.App {
			texts = append(texts, line.Text)
		}
	}
	return strings.Join(texts, "\n")
}

// The person says yes to its folder, once it asks.
func (self *GoAppTestScene) AllowNotes() {
	self.phone.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
}

// The one yes that keeps it running on the nas, after which the phone's app closes.
func (self *GoAppTestScene) KeepOnNasAndClosePhone() {
	t := self.world.t
	t.Helper()
	places, err := self.phone.apps.Places(t.Context(), self.world.key)
	if err != nil {
		t.Fatal(err)
	}
	moved := make(chan error, 1)
	go func() {
		moved <- self.phone.apps.RunOn(t.Context(), self.world.key, self.nas.id, places.Digest, nil, nil)
	}()
	if err := goAppTestAwaited(self.world, "the nas to run it", moved); err != nil {
		t.Fatal(err)
	}
	self.nas.awaitState(GoAppStateRunning)
	self.phone.close()
	if state := self.phone.view().State; state != GoAppStateStopped {
		t.Errorf("the phone's own run is %s after its app closed", state)
	}
}

func (self *GoAppTestScene) SetStorageAway(away bool) {
	self.nas.repo.setAway(away)
}

// What the network's storage holds of the note.
func (self *GoAppTestScene) StoredNote() string {
	content, _ := self.world.storage.newest("notes-api/notes/a")
	return content
}

// A visitor's connection to the name, as the edge hands it on.
func (self *GoAppTestScene) Visit(ctx context.Context, onNas bool) (net.Conn, error) {
	device := self.phone
	if onNas {
		device = self.nas
	}
	theirs, ours := net.Pipe()
	for {
		_, changed := self.world.changes.Get()
		if listener := device.network.served("tls/443/api"); listener != nil {
			select {
			case listener.visitors <- theirs:
				return ours, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// it runs, and its name comes a moment later
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Waits for what the channel brings while the world's clock moves on.
func (self *GoAppTestScene) Await(what string, answered <-chan string) string {
	self.world.t.Helper()
	return goAppTestAwaited(self.world, what, answered)
}

func goAppTestAwaited[T any](world *goAppTestWorld, what string, answered <-chan T) T {
	world.t.Helper()
	var answer T
	world.await(what, func() bool {
		select {
		case answer = <-answered:
			return true
		default:
			return false
		}
	})
	return answer
}
