//go:build (darwin || linux) && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The server half of TestUrModelsReadsSignedTeeCatalog. A private runner supplies one fresh
// directory and starts the CLI test after ready appears. The daemon hosts the signed catalog
// fixture and selects its Sidecar through the ordinary network-scoped list method.

package sidecar

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestInferCatalogTeeDaemonForUr(t *testing.T) {
	dir, paired := os.LookupEnv("UR_TEST_TEE_CATALOG_DIR")
	if !paired {
		t.Skip("requires the companion CLI test and a private Unix socket directory")
	}
	socket := filepath.Join(dir, "s")
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil || physical != dir || !filepath.IsAbs(dir) || len(socket) > 103 ||
		!regexp.MustCompile(`^ur-test-[0-9]{1,10}$`).MatchString(filepath.Base(dir)) {
		t.Fatal("expected a short physical fixture directory")
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode() != os.ModeDir|0o700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatal("expected a private directory owned by this test")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("expected a fresh directory")
	}

	world := newTestAttestGateWorld(t, false)
	offer := func(version int, joined bool) {
		t.Helper()
		document := testInferModelsTeePolicyDocument(t, version, joined)
		if _, err := world.policyStore.Offer(document, testAttestSign(t, world.keys.release, world.verifier.Namespace(), document)); err != nil {
			t.Fatal(err)
		}
	}
	offer(4, false)
	offer(5, true)
	const tee = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE
	const direct = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT
	// The broker claims A1 and invents its own route IDs. The signed policy alone supplies the
	// two AP labels, pins, profiles and disclosures. The same answer survives the withdrawal.
	answer := &protocol.InferCatalogAnswer{Version: 2, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("teetest", "test-model-27b", tee, "A1"),
		testInferCatalogAnswerModel("chutes", testInferModelsTeeJoinModel, tee, "AP"),
		testInferCatalogAnswerModel("unpinned", "test-model-9b", tee, "AP"),
		testInferCatalogAnswerModel("directtest", "test-model-35b", direct, "none"),
	}}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}
	remote := newTestInferRemoteCatalog(t, fetcher, nil, world.clock)
	// Count the policy reads in remote.Entries without changing what the gate decides.
	var reads atomic.Int32
	remote.policy = func() (*ComputePolicy, error) {
		reads.Add(1)
		return world.gate.PolicyCurrent()
	}
	remote.fetchOnce(t.Context())
	routerWorld := newTestInferRouterWorld(t, func(world *testInferRouterWorld) {
		world.engine = nil
	})
	routerWorld.router.remoteCatalog = remote
	core := &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()}
	// The complete JSON listing now reads the member's Chat choice. Use
	// the synthetic member's in-memory store beside the synthetic policy.
	member := newTestMemberConfigWorld(t)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
			return &sidecarModels{sidecar: core, settings: member.settings, infer: member.infer, store: member.store}, nil
		}, nil),
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: world.policyStore, gate: world.gate}, nil
		}, nil),
		newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			return &sidecarInfer{router: routerWorld.router}, nil
		}, nil),
	}))
	t.Cleanup(core.closeComputeComponents)

	ctx, cancel := context.WithTimeout(t.Context(), testInferWait)
	defer cancel()
	daemon, err := NewDaemon(ctx, &DaemonSettings{
		Instance: "test", StateDirectory: dir, SocketPath: socket, Home: dir,
		Local: DefaultSidecarSettings().LocalSettings, Ingest: testDefaultSettings().Ingest, Version: Version,
	})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- daemon.Run() }()
	defer func() {
		daemon.Close()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()
	network := Id{0x71}
	if err := daemon.AddSidecar(network, core); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonInferMethods(nil) {
		if method.Name == DaemonMethodModelsList {
			if !method.Network {
				t.Fatal("models.list must select the hosted sidecar")
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, ok := daemon.method(DaemonMethodModelsList); !ok {
		t.Fatal("missing models.list")
	}

	// The client half names each step that it has finished on one connection, and goes on once this half
	// has answered it. Its socket listens before ready appears. No private rpc method enters the agent's
	// production method classification.
	listener, err := net.Listen("unix", filepath.Join(dir, "steps"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Mkdir(filepath.Join(dir, "ready"), 0o700); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := listener.(*net.UnixListener).SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client, err := listener.Accept()
	if err != nil {
		t.Fatalf("waiting for the client half, %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	steps := bufio.NewReader(client)
	for i, want := range []string{"withdraw", "complete"} {
		if step, err := steps.ReadString('\n'); err != nil || step != want+"\n" {
			t.Fatalf("waiting for %s, got %q, %v", want, step, err)
		}
		// One text view and two json views per step. The unhosted
		// network must never arrive.
		if got, expected := reads.Load(), int32(3*(i+1)); got != expected {
			t.Fatalf("before %s got %d catalog reads, want %d", want, got, expected)
		}
		if want == "withdraw" {
			offer(6, false)
		}
		if _, err := io.WriteString(client, want+"-done\n"); err != nil {
			t.Fatal(err)
		}
	}
	fetcher.stateLock.Lock()
	fetches := fetcher.fetches
	fetcher.stateLock.Unlock()
	if fetches != 1 {
		t.Fatalf("expected one unchanged broker answer, got %d fetches", fetches)
	}
}
