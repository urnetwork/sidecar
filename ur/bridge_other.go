//go:build !wasip1

// Outside of a Go app: a program that imports ur builds and vets anywhere, and each call answers ErrNotGoApp before any of
// these is reached.

package ur

import "github.com/urnetwork/sidecar/protocol/wire"

var inGoApp = false

// For the tests, which stand for the app.
var (
	testFrames = func(frames []byte) {}
	testOpen   = func(area string, stream uint32) {}
)

func sendFrames(frames []byte) { testFrames(frames) }

func openDevice(stream uint32) { testOpen(wire.AreaDevice, stream) }
func openNet(stream uint32)    { testOpen(wire.AreaNet, stream) }
func openTls(stream uint32)    { testOpen(wire.AreaTls, stream) }
func openEvs(stream uint32)    { testOpen(wire.AreaEvs, stream) }
func openMail(stream uint32)   { testOpen(wire.AreaMail, stream) }
