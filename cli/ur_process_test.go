//go:build !windows

// This test image as ur itself, or as the api such urs use, in a process of its own: TestMain runs it in place of the
// tests where the environment says so (app_daemon_e2e_test.go, and the sdk's sidecar_daemon_e2e_test.go, whose module
// may not import sidecartest).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The release this image runs as, as ur: set, TestMain runs ur in place of the tests.
const testUrProcessVersionVariable = "UR_TEST_PROCESS_VERSION"

// The api such a ur uses, http://127.0.0.1:<port>: a closed port without it. serve makes this image that api.
const testUrProcessApiVariable = "UR_TEST_PROCESS_API"

const testUrProcessApiServe = "serve"

// The end of such a ur's daemon: with it, the daemon has one more file to write once its Sidecars have closed, and writes
// it when the pipe at this path, which it reads, is closed.
const testUrProcessClosingVariable = "UR_TEST_PROCESS_CLOSING"

// How long such a ur waits for a daemon that still closes, a duration: ur's own without it.
const testUrProcessCloseTimeoutVariable = "UR_TEST_PROCESS_CLOSE_TIMEOUT"

// The file a daemon with testUrProcessClosingVariable writes last, in its state.
const testUrLastWriteName = "last-write"

// Has such a ur's daemon run this command once it has the instance's lock, a child that outlives it when it is killed.
const testUrProcessChildVariable = "UR_TEST_PROCESS_CHILD"

// Has such a ur's daemon panic, in a goroutine that nothing of ur's started, once the pipe at this path, which it reads, is
// closed.
const testUrProcessCrashVariable = "UR_TEST_PROCESS_CRASH"

// What that panic says.
const testUrProcessCrashWords = "a synthetic crash"

// A file that such a ur and the daemons it starts, which have no stdio, add what they say on stderr to.
const testUrProcessErrorsVariable = "UR_TEST_PROCESS_ERRORS"

// The pid of the test that such a ur runs for: its daemon reads its callers' ancestry up to it
// (sidecartest.ProcessesFrom), so that an agent which runs the test is no part of it.
const testUrProcessTopVariable = "UR_TEST_PROCESS_TOP"

// A named pipe into which the daemon of such a ur puts the environment of a program it starts, ended by a NUL.
const testUrProcessStartsVariable = "UR_TEST_PROCESS_STARTS"

const testUrClosedAddress = "127.0.0.1:1"

// Runs args as a ur of version: main's own ur, but for the services it reaches, a faster watch of its release, the app's
// own path, which is wherever a folder named urnetwork holds it, and no service manager.
func runTestUrProcess(version string, args []string) int {
	sidecar.Version = version
	if os.Getenv(testUrProcessAppVariable) != "" {
		return runTestAppProcess()
	}
	if path := os.Getenv(testUrProcessErrorsVariable); path != "" {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return 1
		}
		defer file.Close()
		os.Stderr = file
	}
	cli := newTestUrProcessCli()
	ctx, cancel := urSignalContext(context.Background())
	defer cancel()
	if command := os.Getenv(testUrProcessChildVariable); command != "" && slices.Contains(args, "daemon") {
		go startTestUrChild(ctx, cli, command)
	}
	if path := os.Getenv(testUrProcessCrashVariable); path != "" && slices.Contains(args, "daemon") {
		go crashTestUr(path)
	}
	return cli.main(ctx, args)
}

// Such a process's ur, before it is told what to do.
func newTestUrProcessCli() *urCli {
	api := os.Getenv(testUrProcessApiVariable)
	if api == "" {
		api = "http://" + testUrClosedAddress
	}
	cli := newUrCli()
	cli.settings.UnitWaitInterval = 50 * time.Millisecond
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error {
		closed := "http://" + testUrClosedAddress
		if pid, err := strconv.Atoi(os.Getenv(testUrProcessTopVariable)); err == nil {
			settings.Ingest.Processes = sidecartest.ProcessesFrom(pid)
		}
		if path := os.Getenv(testUrProcessStartsVariable); path != "" {
			environment, err := exec.Command("env").Output()
			if err != nil {
				return err
			}
			if err := os.WriteFile(path, append(environment, 0), 0o600); err != nil {
				return err
			}
		}
		settings.ApiUrl, settings.AuthUrl, settings.PlatformUrl = api, api, "ws://"+testUrClosedAddress
		settings.EvsUrl, settings.GkmUrl, settings.SocketsUrl, settings.DnsUrl = closed, closed, closed, closed
		return nil
	}
	cli.hostList = func() (*sidecar.SidecarHostList, error) { return nil, errors.New("no host table in this test") }
	cli.hostProber = newRefusingTestHostProber()
	update := defaultUrUpdateSettings()
	update.ReleasesBaseUrl = "http://" + testUrClosedAddress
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
	if timeout, err := time.ParseDuration(os.Getenv(testUrProcessCloseTimeoutVariable)); err == nil {
		cli.settings.CloseTimeout = timeout
	}
	if path := os.Getenv(testUrProcessClosingVariable); path != "" {
		cli.beforeDaemonUnlock = func(stateDirectory string) {
			if err := writeTestUrLast(stateDirectory, path); err != nil {
				fmt.Fprintf(os.Stderr, "the last write failed: %s\n", err)
			}
		}
	}
	return cli
}

// Runs command, a shell's, once this process's daemon has the lock.
func startTestUrChild(ctx context.Context, cli *urCli, command string) {
	stateDirectory, err := cli.stateDirectory("default")
	for err == nil {
		held, probeErr := sidecar.DaemonLockHeld(stateDirectory)
		if held {
			err = exec.Command("/bin/sh", "-c", command).Start()
			break
		}
		err = probeErr
		select {
		case <-ctx.Done():
			return
		case <-time.After(cli.settings.SpawnRetryInterval):
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "the test's child did not start: %s\n", err)
	}
}

// Ends this process as a panic nobody recovers does, once the pipe at path is closed.
func crashTestUr(path string) {
	pipe, err := os.Open(path)
	if err == nil {
		_, err = io.Copy(io.Discard, pipe)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "the test's crash did not come: %s\n", err)
		return
	}
	panic(testUrProcessCrashWords)
}

// Writes a file through the daemon's own store, begun before the pipe at path is read and put in its place after.
func writeTestUrLast(stateDirectory string, path string) error {
	backend, err := sidecar.NewSidecarOsBackend(stateDirectory)
	if err != nil {
		return err
	}
	file, err := backend.CreateTemp()
	if err != nil {
		return err
	}
	defer file.Discard()
	if _, err := io.WriteString(file, testUrLastWriteName); err != nil {
		return err
	}
	pipe, err := os.Open(path)
	if err != nil {
		return err
	}
	defer pipe.Close()
	if _, err := io.Copy(io.Discard, pipe); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return file.Rename(testUrLastWriteName)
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
