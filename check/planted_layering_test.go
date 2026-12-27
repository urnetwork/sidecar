//go:build sidecar_check

// The layering row's planted violations, and the imports each rule must still allow.

package check

import (
	"slices"
	"testing"
)

func TestLayeringFailsOnTheRootImportingDevice(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/device.go", "package device\n")
	fixture.write("planted.go", "package sidecar\n\nimport _ \"@module@/device\"\n")
	wantFindings(t, fixture.open().rootImportFindings(t), "planted.go:3: the root imports @module@/device")
}

// No leg compiles this file, so only the syntax rule can see it.
func TestLayeringFailsOnAnImportNoLegCompiles(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "//go:build never_set\n\npackage sidecar\n\nimport mcp \"@module@/mcp\"\n\nvar _ = mcp.Name\n")
	wantFindings(t, fixture.open().rootImportFindings(t), "planted.go:5: the root imports @module@/mcp")
}

// CODESTYLE: an internal test file is the package, and obeys its rule.
func TestLayeringFailsOnAnInternalTestImport(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/device.go", "package device\n")
	fixture.write("planted_test.go", "package sidecar\n\nimport _ \"@module@/device\"\n")
	wantFindings(t, fixture.open().rootImportFindings(t), "planted_test.go:3: the root imports @module@/device")
}

// CODESTYLE: an external test package is a separately compiled consumer.
func TestLayeringAllowsAnExternalTestImport(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/device.go", "package device\n")
	fixture.write("planted_test.go", "package sidecar_test\n\nimport _ \"@module@/device\"\n")
	wantFindings(t, fixture.open().rootImportFindings(t))
}

// CODESTYLE: non-test files and mismatched package names cannot claim that boundary.
func TestLayeringFailsOnANonTestFileClaimingTheExternalPackage(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "//go:build never_set\n\npackage sidecar_test\n\nimport _ \"@module@/device\"\n")
	fixture.write("other_test.go", "//go:build never_set\n\npackage other_test\n\nimport _ \"@module@/mcp\"\n")
	wantFindings(t, fixture.open().rootImportFindings(t),
		"other_test.go:5: the root imports @module@/mcp",
		"planted.go:5: the root imports @module@/device")
}

func TestLayeringFailsOnProtocolImportingTheRoot(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/planted.go", "package protocol\n\nimport _ \"@module@\"\n")
	wantFindings(t, fixture.open().protocolImportFindings(t), "protocol/planted.go:3: protocol imports @module@")
}

func TestLayeringFailsOnProtocolImportingConnect(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/planted.go", "package protocol\n\nimport _ \"@connect@/protocol\"\n")
	wantFindings(t, fixture.open().protocolImportFindings(t), "protocol/planted.go:3: protocol imports @connect@/protocol")
}

func TestLayeringFailsOnBridgeImportingProtocol(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/bridge/planted.go", "//go:build never_set\n\npackage bridge\n\nimport _ \"@module@/protocol\"\n")
	wantFindings(t, fixture.open().protocolImportFindings(t), "protocol/bridge/planted.go:5: protocol/bridge imports @module@/protocol")
}

// By whole path elements: protobuf's own module, not whatever starts with its name.
func TestLayeringFailsOnANameThatOnlySharesProtobufsPrefix(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/bridge/planted.go", "//go:build never_set\n\npackage bridge\n\nimport _ \"google.golang.org/protobufx/proto\"\n")
	wantFindings(t, fixture.open().protocolImportFindings(t), "protocol/bridge imports google.golang.org/protobufx/proto")
}

func TestLayeringAllowsProtocolOverBridgeAndProtobuf(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/planted.go", "//go:build never_set\n\npackage protocol\n\nimport (\n\t_ \"fmt\"\n\n\t_ \"@module@/protocol/bridge\"\n\t_ \"google.golang.org/protobuf/proto\"\n)\n")
	fixture.write("protocol/bridge/planted.go", "//go:build never_set\n\npackage bridge\n\nimport (\n\t_ \"crypto/ed25519\"\n\n\t_ \"google.golang.org/protobuf/proto\"\n)\n")
	wantFindings(t, fixture.open().protocolImportFindings(t))
}

func TestLayeringFailsOnTheRootImportingAnEngine(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("evsservice/engine.go", "package evsservice\n")
	fixture.write("planted.go", "package sidecar\n\nimport _ \"@module@/evsservice\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t), "the client package . imports @module@/evsservice")
}

// Every package starts out a client, so a new one is bound the day it appears.
func TestLayeringFailsOnANewPackageImportingAnEngine(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("evsservice/store/store.go", "package store\n")
	fixture.write("newthing/thing.go", "package newthing\n\nimport _ \"@module@/evsservice/store\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t), "the client package newthing imports @module@/evsservice/store")
}

func TestLayeringFailsOnCliImportingAnEngine(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("gkmservice/engine.go", "package gkmservice\n")
	fixture.write("cli/planted.go", "package cli\n\nimport _ \"@module@/gkmservice\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t), "the client package cli imports @module@/gkmservice")
}

// D-REPO-10: the storage engines package links evs, its drop verifier and gkm, and nothing else does.
func TestLayeringAllowsTheStorageEnginesPackageAlone(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("evsservice/engine.go", "package evsservice\n")
	fixture.write("evsservice/dropverify/verify.go", "package dropverify\n")
	fixture.write("gkmservice/engine.go", "package gkmservice\n")
	fixture.write("mailservice/engine.go", "package mailservice\n")
	fixture.write("storageengines/engines.go", "package storageengines\n\nimport (\n\t_ \"@module@/evsservice\"\n\t_ \"@module@/evsservice/dropverify\"\n\t_ \"@module@/gkmservice\"\n\t_ \"@module@/mailservice\"\n)\n")
	fixture.write("cli/planted.go", "package cli\n\nimport _ \"@module@/evsservice\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t),
		"cli/planted.go:3: the client package cli imports @module@/evsservice",
		"storageengines/engines.go:7: the client package storageengines imports @module@/mailservice")
}

// A cli leg links the storage engines through their package alone: one reached through another package is still a finding.
func TestLayeringFailsOnACliLegLinkingAStorageEngineThroughAnotherPackage(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs("cli linux/amd64")
	fixture.write("gkmservice/engine.go", "package gkmservice\n")
	fixture.write("evsservice/engine.go", "package evsservice\n\nimport _ \"@module@/gkmservice\"\n")
	fixture.write("mcp/mcp.go", "package mcp\n\nimport _ \"@module@/gkmservice\"\n")
	fixture.write("storageengines/engines.go", "package storageengines\n\nimport _ \"@module@/evsservice\"\n")
	fixture.write("cli/planted.go", "package cli\n\nimport (\n\t_ \"@module@/mcp\"\n\t_ \"@module@/storageengines\"\n)\n")
	wantFindings(t, fixture.open().legEngineFindings(t), "cli linux/amd64 links @module@/gkmservice")
}

// §22.4's T2 hosts engines in sidecartest, and §4.4 lets a service reach a peer.
func TestLayeringAllowsEnginesAndSidecartestToImportEngines(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("evsservice/engine.go", "package evsservice\n")
	fixture.write("gkmservice/engine.go", "package gkmservice\n\nimport _ \"@module@/evsservice\"\n")
	fixture.write("sidecartest/net.go", "package sidecartest\n\nimport _ \"@module@/evsservice\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t))
}

// An engine ships in server, so it may link a peer, but sidecartest's fakes reach no release at all.
func TestLayeringFailsOnAnEngineLinkingSidecartest(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs("engines linux/amd64")
	fixture.write("sidecartest/net.go", "package sidecartest\n")
	fixture.write("evsservice/engine.go", "package evsservice\n\nimport _ \"@module@/sidecartest\"\n")
	wantFindings(t, fixture.open().legEngineFindings(t), "engines linux/amd64 links @module@/sidecartest")
}

// Each import here is allowed on its own, and the closure still reaches an engine.
func TestLayeringFailsOnAnEngineThroughSidecartest(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs("cli linux/amd64")
	fixture.write("evsservice/engine.go", "package evsservice\n")
	fixture.write("sidecartest/net.go", "package sidecartest\n\nimport _ \"@module@/evsservice\"\n")
	fixture.write("mcp/mcp.go", "package mcp\n\nimport _ \"@module@/sidecartest\"\n")
	fixture.write("cli/planted.go", "package cli\n\nimport _ \"@module@/mcp\"\n")
	wantFindings(t, fixture.open().legEngineFindings(t),
		"cli linux/amd64 links @module@/evsservice",
		"cli linux/amd64 links @module@/sidecartest")
}

func TestLayeringFailsOnDeviceImportingTheRoot(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/planted.go", "package device\n\nimport _ \"@module@\"\n")
	wantFindings(t, fixture.open().deviceImportFindings(t), "device/planted.go:3: device imports @module@")
}

func TestLayeringFailsOnDeviceImportingProtocol(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/planted.go", "package device\n\nimport _ \"@module@/protocol\"\n")
	wantFindings(t, fixture.open().deviceImportFindings(t), "device imports @module@/protocol")
}

// §4.4 binds device's hook files as well: under the tag it keeps an installer of its own (testhook.go),
// so a tagged file there has no reason to reach the root.
func TestLayeringFailsOnDevicesTaggedHookFileImportingTheRoot(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/device.go", "package device\n\nimport (\n\t_ \"@connect@\"\n\t_ \"@module@/protocol/bridge\"\n)\n")
	fixture.write("device/testhook_enabled.go", "//go:build sidecar_testhooks\n\npackage device\n\nimport _ \"@module@\"\n")
	wantFindings(t, fixture.open().deviceImportFindings(t), "device/testhook_enabled.go:5: device imports @module@")
}

func TestLayeringFailsOnAParentImportingItsChild(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("mcp/mcp.go", "package mcp\n\nimport _ \"@module@/mcp/tools\"\n")
	fixture.write("mcp/tools/tools.go", "package tools\n")
	wantFindings(t, fixture.open().parentImportFindings(t), "mcp imports its child @module@/mcp/tools")
}

func TestLayeringFailsOnAPbGoOutsideProtocol(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("mcp/record.pb.go", "package mcp\n")
	wantFindings(t, fixture.open().protoHomeFindings(t), "mcp/record.pb.go: generated protobuf outside protocol and protocol/bridge")
}

func TestLayeringFailsOnGoappImportingTheRoot(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("goapp/goapp.go", "package goapp\n\nimport (\n\t_ \"go/build\"\n\n\t_ \"golang.org/x/mod/modfile\"\n\n\t_ \"@module@\"\n)\n")
	wantFindings(t, fixture.open().goAppImportFindings(t), "goapp/goapp.go:8: goapp imports @module@")
}

// The root and ur may import protocol/wire, and neither of the two that a Go app carries brings anything else along.
func TestLayeringFailsOnWhatEveryGoAppWouldCarry(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("protocol/wire/wire.go", "package wire\n\nimport _ \"io\"\n")
	fixture.write("planted.go", "package sidecar\n\nimport _ \"@module@/protocol/wire\"\n")
	fixture.write("ur/ur.go", "package ur\n\nimport (\n\t_ \"net\"\n\n\t_ \"@module@/protocol/wire\"\n)\n")
	wantFindings(t, fixture.open().goAppWireImportFindings(t))
	wantFindings(t, fixture.open().rootImportFindings(t))
	fixture.write("ur/ur.go", "package ur\n\nimport _ \"@module@/protocol/bridge\"\n")
	wantFindings(t, fixture.open().goAppWireImportFindings(t), "ur/ur.go:3: ur imports @module@/protocol/bridge, which every Go app would carry")
	fixture.write("protocol/wire/wire.go", "package wire\n\nimport _ \"google.golang.org/protobuf/proto\"\n")
	fixture.write("ur/ur.go", "package ur\n")
	wantFindings(t, fixture.open().goAppWireImportFindings(t), "protocol/wire/wire.go:3: protocol/wire imports google.golang.org/protobuf/proto, which every Go app would carry")
}

// The root may import fill, which brings nothing of this repository along into Apple's AutoFill extension.
func TestLayeringFailsOnWhatTheAutoFillExtensionWouldCarry(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("fill/fill.go", "package fill\n\nimport (\n\t_ \"io\"\n\n\t_ \"golang.org/x/net/publicsuffix\"\n)\n")
	fixture.write("planted.go", "package sidecar\n\nimport _ \"@module@/fill\"\n")
	wantFindings(t, fixture.open().fillImportFindings(t))
	wantFindings(t, fixture.open().rootImportFindings(t))
	fixture.write("fill/fill.go", "package fill\n\nimport _ \"@module@/protocol\"\n")
	wantFindings(t, fixture.open().fillImportFindings(t), "fill/fill.go:3: fill imports @module@/protocol, which Apple's AutoFill extension would carry")
}

// D-WASM-8: the extension's leg reaches goapp through device, whose own rule is the first fence.
func TestLayeringFailsOnTheExtensionLinkingGoapp(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs("gomobile ios/arm64 extension")
	fixture.write("goapp/goapp.go", "package goapp\n")
	wantFindings(t, fixture.open().goAppLegFindings(t))
	fixture.write("device/planted.go", "package device\n\nimport _ \"@module@/goapp\"\n")
	wantFindings(t, fixture.open().goAppLegFindings(t), "gomobile ios/arm64 extension links @module@/goapp, which builds Go apps")
}

func TestLayeringFailsOnThePageWorkerLinkingGoapp(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName, "sidecar_http js/wasm")
	fixture.write("goapp/goapp.go", "package goapp\n")
	fixture.write("planted_page.go", "//go:build sidecar_page || sidecar_http\n\npackage sidecar\n\nimport _ \"@module@/goapp\"\n")
	wantFindings(t, fixture.open().goAppLegFindings(t),
		"sidecar_http js/wasm links @module@/goapp, which builds Go apps",
		sidecarPageLegName+" links @module@/goapp, which builds Go apps")
}

func TestLayeringFailsOnAPhoneLinkingTheGoAppEngine(t *testing.T) {
	fixture := newFixture(t)
	legNames := []string{"root linux/amd64", "gomobile android/arm64", "gomobile ios/arm64", "gomobile ios/arm64 extension", sidecarPageLegName}
	fixture.keepLegs(legNames...)
	fixture.write("goappengine/engine.go", "package goappengine\n")
	wantFindings(t, fixture.open().goAppEngineLegFindings(t))
	fixture.write("planted_engine.go", "package sidecar\n\nimport _ \"@module@/goappengine\"\n")
	want := []string{}
	for _, name := range legNames[1:] {
		want = append(want, name+" links @module@/goappengine, which runs Go apps on desktops alone")
	}
	slices.Sort(want)
	wantFindings(t, fixture.open().goAppEngineLegFindings(t), want...)
}
