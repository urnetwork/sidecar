//go:build !ios_extension && !sidecar_http

// Work with the store that goes on while the device leaves its network. The identity is gone by then, which ends that
// work alone. The store is the stand-in of the drop's tests; a push that it has answered is what the identity goes after.

package sidecar

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The drop's world with a hand on the device's identity: afterPush takes it as soon as the store has answered a push.
func newEvsIdentityGoneWorld(t *testing.T, afterPush bool) (writer *evsTestWriter, slotPath string, identity *atomic.Pointer[SidecarIdentity]) {
	t.Helper()
	writer, _, capture, slotPath := testIndexDropEvsWorld(t)
	identity = &atomic.Pointer[SidecarIdentity]{}
	identity.Store(writer.test.client.args.Identity())
	writer.test.client.args.Identity = identity.Load
	writer.test.client.args.Transport = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		capture.ServeHTTP(response, request)
		if afterPush && strings.HasSuffix(request.URL.Path, "/push") {
			identity.Store(nil)
		}
	})}
	writer.test.client.http.transport = wrapSidecarApiTransport(writer.test.client.args.Transport)
	return writer, slotPath, identity
}

// The two ways an index file is written, each over the version of path that stands.
func evsIdentityGoneWrites(t *testing.T, writer *evsTestWriter, path string) map[string]func() (*indexCommitted, error) {
	t.Helper()
	store := newIndexEvsStore(writer.repo, nil, false)
	head, err := store.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	signedTimeMs := writer.test.clock.Now().UnixMilli()
	files := []*indexPushFile{{path: path, plaintext: []byte("a slot without its first entry"), replaces: head.version}}
	return map[string]func() (*indexCommitted, error){
		"a commit": func() (*indexCommitted, error) {
			return store.Commit(t.Context(), &indexPush{pushId: NewId(), baseVersion: head.version, indexEpoch: head.indexEpoch, signedTimeMs: signedTimeMs, files: files})
		},
		"a closure": func() (*indexCommitted, error) {
			return store.Closure(t.Context(), &indexClosurePush{pushId: NewId(), erasureId: NewId(), baseVersion: head.version, signedTimeMs: signedTimeMs, files: files})
		},
	}
}

// A device that left its network while its search index was being written took the whole daemon down: the write was noted
// under an identity that was gone once the store had answered.
func TestAnIndexIsWrittenWhileTheDeviceLeavesItsNetwork(t *testing.T) {
	for _, name := range []string{"a commit", "a closure"} {
		writer, path, identity := newEvsIdentityGoneWorld(t, true)
		signer := identity.Load().SidecarId
		committed, err := evsIdentityGoneWrites(t, writer, path)[name]()
		if err != nil || len(committed.files) != 1 || committed.files[0].path != path || committed.files[0].signerSidecarId != signer {
			t.Errorf("%s: %+v, %v", name, committed, err)
		}
		if identity.Load() != nil {
			t.Errorf("%s: the identity was still there, so nothing was tried", name)
		}
	}
}

// Each other piece of work that asks for the device's own id ends with a plain error once the device has left.
func TestWorkEndsPlainlyOnceTheDeviceLeftItsNetwork(t *testing.T) {
	writer, path, identity := newEvsIdentityGoneWorld(t, false)
	calls := map[string]func() error{
		"who may drop": func() error { return writer.repo.dropSigner(false) },
		"the older versions of an erasure": func() error {
			_, err := writer.repo.EraseOlderVersions(t.Context(), &EvsEraseOlderArgs{ErasureId: NewId(), Paths: []string{"a.txt"}})
			return err
		},
		"an erasure's role": func() error {
			_, err := writer.repo.fileEraseRole(t.Context(), NewId())
			return err
		},
	}
	for name, write := range evsIdentityGoneWrites(t, writer, path) {
		calls[name] = func() error {
			_, err := write()
			return err
		}
	}
	identity.Store(nil)
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrSidecarNoIdentity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (&evsPrefixJudge{client: writer.test.client}).mayRepair() {
		t.Error("a device that left its network repairs a prefix")
	}
}

// No work with the store asks for a part of the identity without looking whether there is one: EvsClient.ownSidecarId is
// how it asks.
func TestNoWorkTakesTheIdentityForGranted(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Fatalf("no source files: %v", err)
	}
	files, helperCount := token.NewFileSet(), 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_testhooks.go") {
			continue
		}
		parsed, err := parser.ParseFile(files, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if function, ok := node.(*ast.FuncDecl); ok && function.Name.Name == "ownSidecarId" {
				helperCount++
			}
			part, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			call, ok := part.X.(*ast.CallExpr)
			if !ok {
				return true
			}
			asked, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || asked.Sel.Name != "Identity" {
				return true
			}
			if from, ok := asked.X.(*ast.SelectorExpr); ok && from.Sel.Name == "args" {
				t.Errorf("%s takes the identity's %s with no look whether there is one", files.Position(part.Pos()), part.Sel.Name)
			}
			return true
		})
	}
	if helperCount != 1 {
		t.Errorf("%d functions named ownSidecarId", helperCount)
	}
}
