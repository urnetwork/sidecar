// How a relay ends once its harness is gone: a harness that leaves, or crashes, leaves no `ur mcp` behind, whatever its
// last lines wait for.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// Two lines of a harness's: the second waits behind the first, and the end of stdin behind both.
var testRelayLastLines = []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`}

// A connection that its daemon has ended already.
func testRelayEndedConnection() *urRelayConnection {
	return newUrRelayConnection(io.NopCloser(nil), &bytes.Buffer{})
}

// The harness writes its last lines and closes stdin, or the relay is terminated, while the first line can't go: the relay
// ends.
func TestRelayEndsWithItsHarness(t *testing.T) {
	for _, c := range []struct {
		name string
		// the daemon at each dial, with the far ends the test closes
		dial func(ctx context.Context, dials int) (*urRelayConnection, io.Closer, error)
	}{
		{name: "the first daemon takes the connection and never answers its hello", dial: func(ctx context.Context, dials int) (*urRelayConnection, io.Closer, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}},
		{name: "the daemon ended and none starts", dial: func(ctx context.Context, dials int) (*urRelayConnection, io.Closer, error) {
			if dials == 1 {
				return testRelayEndedConnection(), nil, nil
			}
			return nil, nil, errors.New("no daemon answers and none could start")
		}},
		{name: "the daemon reads nothing", dial: func(ctx context.Context, dials int) (*urRelayConnection, io.Closer, error) {
			near, far := net.Pipe()
			return newUrRelayConnection(near, near), far, nil
		}},
	} {
		for _, terminated := range []bool{false, true} {
			name := c.name
			if terminated {
				name += ", terminated"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cli, _, _ := newTestUrCli("")
					stdin, harness := io.Pipe()
					defer harness.Close()
					cli.stdin = stdin
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					dials, farEnds := 0, []io.Closer{}
					defer func() {
						for _, far := range farEnds {
							far.Close()
						}
					}()
					finished := make(chan error, 1)
					go func() {
						finished <- runUrRelay(ctx, cli, "", func(ctx context.Context) (*urRelayConnection, error) {
							dials++
							connection, far, err := c.dial(ctx, dials)
							if far != nil {
								farEnds = append(farEnds, far)
							}
							return connection, err
						})
					}()
					// the relay has lost its first daemon, where it does, before the harness writes
					synctest.Wait()
					// one writer: two would wait on the pipe's own lock, which synctest doesn't see through
					go func() {
						for _, line := range testRelayLastLines {
							io.WriteString(harness, line+"\n")
						}
					}()
					synctest.Wait()
					want, wait := errUrRelayHarnessLeft, cli.settings.RelayEndTimeout
					if terminated {
						want, wait = context.Canceled, 0
						cancel()
					} else {
						harness.Close()
					}
					end := time.Now()
					select {
					case err := <-finished:
						if !errors.Is(err, want) || time.Since(end) != wait {
							t.Errorf("the relay ended after %s with %v, want %s and %v", time.Since(end), err, wait, want)
						}
					case <-time.After(time.Hour):
						t.Error("the relay still runs an hour after its harness left")
					}
				})
			})
		}
	}
}

// What a harness wrote just before it left still goes, in its order, to a daemon that is back in time.
func TestRelaySendsTheLastLinesToADaemonThatIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cli, _, _ := newTestUrCli("")
		stdin, harness := io.Pipe()
		cli.stdin = stdin
		received := make(chan string, 8)
		dials := 0
		finished := make(chan error, 1)
		go func() {
			finished <- runUrRelay(t.Context(), cli, "", func(context.Context) (*urRelayConnection, error) {
				dials++
				switch dials {
				case 1:
					return testRelayEndedConnection(), nil
				case 2:
					return nil, errors.New("no daemon yet")
				}
				near, far := net.Pipe()
				go func() {
					defer close(received)
					defer far.Close()
					for scanner := bufio.NewScanner(far); scanner.Scan(); {
						received <- scanner.Text()
					}
				}()
				return newUrRelayConnection(near, near), nil
			})
		}()
		synctest.Wait()
		for _, line := range testRelayLastLines {
			io.WriteString(harness, line+"\n")
		}
		harness.Close()
		if err := <-finished; err != nil {
			t.Errorf("the relay ended with %v", err)
		}
		lines := []string{}
		for line := range received {
			lines = append(lines, line)
		}
		if !slices.Equal(lines, testRelayLastLines) {
			t.Errorf("the daemon that came back read %q", lines)
		}
	})
}
