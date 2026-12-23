//go:build !windows

// This test image as ur itself, or as the api such urs use, in a process of its own: TestMain runs it in place of the
// tests where the environment says so (app_daemon_e2e_test.go, and the sdk's sidecar_daemon_e2e_test.go, whose module
// may not import sidecartest).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The release this image runs as, as ur: set, TestMain runs ur in place of the tests.
const testUrProcessVersionVariable = "UR_TEST_PROCESS_VERSION"

// The api such a ur uses, http://127.0.0.1:<port>: a closed port without it. serve makes this image that api.
const testUrProcessApiVariable = "UR_TEST_PROCESS_API"

const testUrProcessApiServe = "serve"

const testUrClosedAddress = "127.0.0.1:1"

// Runs args as a ur of version: main's own ur, but for the services it reaches, a faster watch of its release, the app's
// own path, which is wherever a folder named urnetwork holds it, and no service manager.
func runTestUrProcess(version string, args []string) int {
	sidecar.Version = version
	api := os.Getenv(testUrProcessApiVariable)
	if api == "" {
		api = "http://" + testUrClosedAddress
	}
	cli := newUrCli()
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error {
		closed := "http://" + testUrClosedAddress
		settings.ApiUrl, settings.AuthUrl, settings.PlatformUrl = api, api, "ws://"+testUrClosedAddress
		settings.EvsUrl, settings.GkmUrl, settings.SocketsUrl, settings.DnsUrl = closed, closed, closed, closed
		return nil
	}
	cli.hostList = func() (*sidecar.SidecarHostList, error) { return nil, errors.New("no host table in this test") }
	cli.hostProber = newRefusingTestHostProber()
	update := defaultUrUpdateSettings()
	update.StatementBaseUrl, update.ArtifactBaseUrl = "http://"+testUrClosedAddress, "http://"+testUrClosedAddress
	update.SystemConfigPath = "/nonexistent"
	update.WatchInterval, update.RestartIdleTimeout = 50*time.Millisecond, 200*time.Millisecond
	if executable, err := os.Executable(); err == nil && filepath.Base(filepath.Dir(executable)) == "urnetwork" {
		update.AppBinPaths = []string{executable}
	}
	cli.settings.Update = update
	cli.unitRunner = func(cli *urCli) unitRunner {
		return func(ctx context.Context, name string, args ...string) error {
			return errors.New("no service manager in this test")
		}
	}
	ctx, cancel := urSignalContext()
	defer cancel()
	return cli.main(ctx, args)
}

// What the served api says of itself on its first line of stdout: where it is, and one signed-in device of each of two
// members of a team.
type testUrApiAnswer struct {
	Url              string     `json:"url"`
	NetworkId        sidecar.Id `json:"network_id"`
	ClientId         sidecar.Id `json:"client_id"`
	ByClientJwt      string     `json:"by_client_jwt"`
	OtherByClientJwt string     `json:"other_by_client_jwt"`
}

// Serves sidecartest's api on a loopback port until stdin ends.
func serveTestUrApi() int {
	err := func() error {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		clock, faults := sidecar.RealClock{}, sidecartest.NewFaultQueue()
		cluster, err := sidecartest.NewFakeBlobs(clock, faults, nil, sidecartest.DefaultFakeBlobsSettings()).FirstCluster()
		if err != nil {
			return err
		}
		settings := sidecartest.DefaultFakeApiSettings()
		// a proof names the url it was sent to
		settings.Origin = "http://" + listener.Addr().String()
		settings.AuthOrigin = settings.Origin
		api := sidecartest.NewFakeApi(context.Background(), clock, faults, nil, cluster, settings)
		answer := &testUrApiAnswer{Url: settings.Origin, NetworkId: sidecar.NewId(), ClientId: sidecar.NewId()}
		answer.ByClientJwt = api.MemberDeviceToken(answer.NetworkId, answer.ClientId, sidecar.NewId(), sidecar.NewId())
		answer.OtherByClientJwt = api.MemberDeviceToken(answer.NetworkId, sidecar.NewId(), sidecar.NewId(), sidecar.NewId())
		line, err := json.Marshal(answer)
		if err != nil {
			return err
		}
		go http.Serve(listener, api)
		fmt.Println(string(line))
		_, err = io.Copy(io.Discard, os.Stdin)
		return err
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
