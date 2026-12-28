//go:build !windows

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon of an instance whose state and socket lie in directory, not serving yet. beforeUnlock is what it closes under
// the instance's lock.
func newTestTurnDaemon(directory string, autoSpawned bool, beforeUnlock func()) (*sidecar.Daemon, error) {
	// its callers are the test's own processes, whoever started the test
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.Processes = sidecartest.ProcessesFrom(os.Getpid())
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "work",
		StateDirectory: filepath.Join(directory, "state"),
		SocketPath:     filepath.Join(directory, "s"),
		Local:          sidecar.DefaultSidecarSettings().LocalSettings,
		AutoSpawned:    autoSpawned,
		Ingest:         ingest,
		Processes:      ingest.Processes,
		Version:        sidecar.Version,
		BeforeUnlock:   beforeUnlock,
	})
	if err != nil {
		return nil, err
	}
	return daemon, daemon.RegisterMethod(daemon.EndMethod(&sidecar.DaemonEndArgs{Name: urMethodDaemonEnd, QuietTimeout: time.Millisecond}))
}

// Serves daemon until the test ends, the channel closing once it has let go of its lock.
func serveTestTurnDaemon(t *testing.T, daemon *sidecar.Daemon) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-done
	})
	return done
}

// What a daemon's wait for its turn came to.
type testTurn struct {
	daemon *sidecar.Daemon
	err    error
}

// Starts a daemon of directory's instance once it is free, telling tried of each try that found it taken.
func startTestTurn(ctx context.Context, cli *urCli, directory string, unit bool, autoSpawned bool, tried func()) <-chan testTurn {
	turn := make(chan testTurn, 1)
	onceFree := &urDaemonOnceFree{
		Unit:        unit,
		AutoSpawned: autoSpawned,
		Start: func() (*sidecar.Daemon, error) {
			daemon, err := newTestTurnDaemon(directory, autoSpawned, nil)
			if err != nil {
				tried()
			}
			return daemon, err
		},
		Answers: cli.daemonAnswers,
		AskHandOver: func(ctx context.Context) bool {
			answered, _, _ := cli.askDaemonEnd(ctx, &sidecar.DaemonEndParams{HandOver: true})
			return answered
		},
		Settings: cli.settings,
		Log:      sidecar.NewNoopLogger(),
	}
	go func() {
		daemon, err := onceFree.start(ctx)
		turn <- testTurn{daemon: daemon, err: err}
	}()
	return turn
}

// A signal each time count tries more found the instance taken.
func countTestTurns(count int64) (<-chan struct{}, func()) {
	reached, tries := make(chan struct{}, 1), atomic.Int64{}
	return reached, func() {
		if tries.Add(1)%count == 0 {
			select {
			case reached <- struct{}{}:
			default:
			}
		}
	}
}

// Waits for signalled, failing with what did not happen.
func awaitTestTurn[T any](t *testing.T, signalled <-chan T, what string) (value T) {
	t.Helper()
	select {
	case value = <-signalled:
	case <-time.After(time.Minute):
		t.Fatal(what)
	}
	return value
}

// A daemon that ended by itself still sends its record and closes its Sidecars, and answers nobody any more. The one a ur
// spawns meanwhile takes the instance as soon as the last one let go of it, not before, and gives up with the ur that
// waits for it. Where a daemon does answer, the spawned one leaves at once and changes nothing for it.
func TestASpawnedDaemonWaitsForTheLastOneToClose(t *testing.T) {
	directory := shortTestDirectory(t)
	closing, closed := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(closed) })
	defer release()
	last, err := newTestTurnDaemon(directory, true, func() {
		close(closing)
		<-closed
	})
	if err != nil {
		t.Fatal(err)
	}
	serveTestTurnDaemon(t, last)
	cli, _, _ := newTestUrCli(filepath.Join(directory, "s"))

	if turn := awaitTestTurn(t, startTestTurn(t.Context(), cli, directory, false, true, func() {}), "a spawned daemon waits though one answers"); !errors.Is(turn.err, sidecar.ErrDaemonRunning) {
		t.Fatalf("beside a daemon that answers: %v", turn.err)
	}
	if answered := cli.daemonAnswers(t.Context()); !answered {
		t.Fatal("the daemon that ran ended for the one spawned")
	}

	last.Close()
	awaitTestTurn(t, closing, "the last daemon closes nothing under its lock")
	cli.settings.SpawnWaitTimeout = 20 * time.Millisecond
	if turn := awaitTestTurn(t, startTestTurn(t.Context(), cli, directory, false, true, func() {}), "a spawned daemon waits without end"); !errors.Is(turn.err, sidecar.ErrDaemonRunning) {
		t.Fatalf("while the last daemon closes for long: %v", turn.err)
	}
	if turn := awaitTestTurn(t, startTestTurn(t.Context(), cli, directory, false, false, func() {}), "a daemon run by hand waits"); !errors.Is(turn.err, sidecar.ErrDaemonRunning) {
		t.Fatalf("run by hand: %v", turn.err)
	}
	cli.settings.SpawnWaitTimeout = time.Minute
	tries, tried := countTestTurns(3)
	next := startTestTurn(t.Context(), cli, directory, false, true, tried)
	awaitTestTurn(t, tries, "the spawned daemon does not try again")
	select {
	case turn := <-next:
		t.Fatalf("two daemons on one state, or none: %v", turn.err)
	default:
	}
	release()
	turn := awaitTestTurn(t, next, "the spawned daemon never got its turn")
	if turn.err != nil {
		t.Fatal(turn.err)
	}
	serveTestTurnDaemon(t, turn.daemon)
}

// ur install-daemon where ur login's daemon still runs: the unit's daemon does not fail, which systemd gives up after
// five times, but waits and has the other hand over once no session of a person is open. One a person runs by hand it
// waits out, and a stop ends its wait.
func TestAUnitsDaemonTakesOver(t *testing.T) {
	for _, autoSpawned := range []bool{true, false} {
		directory := shortTestDirectory(t)
		running, err := newTestTurnDaemon(directory, autoSpawned, nil)
		if err != nil {
			t.Fatal(err)
		}
		done := serveTestTurnDaemon(t, running)
		cli, _, _ := newTestUrCli(filepath.Join(directory, "s"))
		cli.settings.UnitWaitInterval = time.Millisecond
		session, err := sidecar.DialDaemon(t.Context(), filepath.Join(directory, "s"), cli.hello(sidecar.DaemonModeControl))
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()

		stopped, stop := context.WithCancel(t.Context())
		tries, tried := countTestTurns(5)
		turns := startTestTurn(stopped, cli, directory, true, false, tried)
		awaitTestTurn(t, tries, "a unit's daemon does not wait")
		stop()
		if turn := awaitTestTurn(t, turns, "a stop does not end a unit's wait"); !errors.Is(turn.err, context.Canceled) {
			t.Fatalf("spawned %v: a unit's daemon stopped while it waits: %v", autoSpawned, turn.err)
		}

		tries, tried = countTestTurns(5)
		turns = startTestTurn(t.Context(), cli, directory, true, false, tried)
		awaitTestTurn(t, tries, "a unit's daemon does not wait")
		var refused *sidecar.DaemonRpcError
		if err := session.Call(t.Context(), "synthetic.absent", nil, false, nil); !errors.As(err, &refused) {
			t.Errorf("spawned %v: a person's session was cut: %v", autoSpawned, err)
		}
		session.Close()
		if !autoSpawned {
			awaitTestTurn(t, tries, "a unit's daemon does not wait")
			select {
			case <-done:
				t.Fatal("a daemon run by hand handed over")
			default:
			}
			running.Close()
		}
		awaitTestTurn(t, done, "the spawned daemon did not hand over")
		turn := awaitTestTurn(t, turns, "the unit's daemon never got its turn")
		if turn.err != nil {
			t.Fatal(turn.err)
		}
		serveTestTurnDaemon(t, turn.daemon)
	}
}

// ur uninstall-daemon --purge ends the daemon a ur spawned, which no unit stops, before it deletes the state, so nothing
// the daemon still writes as it closes comes after; a daemon that does not end keeps the state and the key store's item,
// and the person is told so.
func TestUrUninstallDaemonPurgeEndsTheDaemonFirst(t *testing.T) {
	for _, hangs := range []bool{false, true} {
		directory := shortTestDirectory(t)
		state := filepath.Join(directory, "state")
		closed := make(chan struct{})
		release := sync.OnceFunc(func() { close(closed) })
		defer release()
		if !hangs {
			release()
		}
		daemon, err := newTestTurnDaemon(directory, true, func() {
			<-closed
			// as a Sidecar's record does as it is closed
			if err := os.WriteFile(filepath.Join(state, "record"), []byte("synthetic"), 0o600); err != nil {
				t.Errorf("the state went before the daemon: %v", err)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}}
		for _, method := range append(urDaemonMethods("work", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }), (&testUrMigrations{}).methods()...) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
		done := serveTestTurnDaemon(t, daemon)
		cli, _, unitPath := newTestStoreUninstallCli(t, filepath.Join(directory, "s"), runner, "y")
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return nil, nil }
		stderr := &strings.Builder{}
		cli.stdout, cli.stderr = &strings.Builder{}, stderr
		if hangs {
			cli.settings.DaemonEndTimeout = 50 * time.Millisecond
		}
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		_, stateErr := os.Stat(state)
		_, unitErr := os.Stat(unitPath)
		if hangs {
			if code == urExitOk || stateErr != nil || !strings.Contains(stderr.String(), "a daemon of instance work still runs, so its state stays in "+state+": end its process") {
				t.Errorf("beside a daemon that does not end: exit %d %q, the state %v", code, stderr.String(), stateErr)
			}
			release()
			awaitTestTurn(t, done, "the daemon was not asked to end")
			continue
		}
		if code != urExitOk || !errors.Is(stateErr, fs.ErrNotExist) || !errors.Is(unitErr, fs.ErrNotExist) {
			t.Errorf("exit %d %q, the state %v, the unit %v", code, stderr.String(), stateErr, unitErr)
		}
		awaitTestTurn(t, done, "the daemon outlived its state")
	}
}
