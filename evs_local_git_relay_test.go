//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise both ends of a Git session while the other process still has its input open.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// Neither a partial command nor an unread capabilities response should keep the helper alive before dialing.
func TestEvsGitRemoteHelperCancelBeforeConnect(t *testing.T) {
	for _, command := range []string{"connect git-", "capabilities\n"} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stdin, input := io.Pipe()
			defer input.Close()
			output, stdout := io.Pipe()
			defer output.Close()
			done := make(chan int, 1)
			go func() {
				done <- EvsGitRemoteHelper(ctx, &EvsGitRemoteHelperArgs{
					Url:   "ur://team.example/id:" + evsTestId("commands").String(),
					Stdin: stdin, Stdout: stdout, Stderr: io.Discard,
				})
			}()
			if _, err := io.WriteString(input, command); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			cancel()
			synctest.Wait()
			select {
			case code := <-done:
				if code == 0 {
					t.Fatalf("cancelled command %q succeeded", command)
				}
			default:
				t.Fatalf("cancelled command %q still blocked", command)
			}
		})
	}
}

// The peer has finished reading, but still has a reply for Git.
type evsGitClosedSenderTest struct {
	net.Conn
	attempt chan string
}

func (self *evsGitClosedSenderTest) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	self.attempt <- "write"
	return 0, io.ErrClosedPipe
}

func (self *evsGitClosedSenderTest) CloseWrite() error {
	self.attempt <- "half-close"
	return syscall.ENOTCONN
}

// The daemon's last bytes arrive after the sender observed a peer close. An unsent request still fails.
func TestEvsGitRemoteHelperDrainsPeerClose(t *testing.T) {
	for _, operation := range []string{"write", "half-close"} {
		synctest.Test(t, func(t *testing.T) {
			peer, stream := net.Pipe()
			defer peer.Close()
			defer stream.Close()
			helper := &evsGitClosedSenderTest{Conn: stream, attempt: make(chan string, 1)}
			command := "connect git-upload-pack\n"
			if operation == "write" {
				command += "0000"
			}
			var out bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- EvsGitRemoteHelper(t.Context(), &EvsGitRemoteHelperArgs{
					Url:   "ur://team.example/id:" + evsTestId("tail").String(),
					Dial:  func(context.Context, string, string) (io.ReadWriteCloser, error) { return helper, nil },
					Stdin: strings.NewReader(command), Stdout: &out, Stderr: io.Discard,
				})
			}()
			if actual := <-helper.attempt; actual != operation {
				t.Fatalf("saw %s, wanted %s", actual, operation)
			}
			synctest.Wait()
			if _, err := io.WriteString(peer, "0008NAK\n"); err != nil {
				t.Fatalf("lost the reply after %s, %v", operation, err)
			}
			peer.Close()
			if code := <-done; (code == 0) != (operation == "half-close") || out.String() != "\n0008NAK\n" {
				t.Fatalf("%s exit %d, reply %q", operation, code, out.String())
			}
		})
	}
}

// Model a descendant keeping the write descriptor open. A direct service cancellation must release the read
// without waiting for the descendant. A successful reply must drain its tail before returning.
func TestEvsGitReplyDrainReleasesRetainedOutput(t *testing.T) {
	for _, retained := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reply, child := io.Pipe()
			defer child.Close()
			defer reply.Close()
			var out bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- evsDrainGitReply(ctx, &out, reply) }()
			if _, err := io.WriteString(child, "first"); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			want := "first"
			if retained {
				cancel()
			} else {
				if _, err := io.WriteString(child, "tail"); err != nil {
					t.Fatal(err)
				}
				want += "tail"
				child.Close()
			}
			synctest.Wait()
			select {
			case err := <-done:
				if (err != nil) != retained || out.String() != want {
					t.Fatalf("retained %v, reply %q, %v", retained, out.String(), err)
				}
			default:
				t.Fatalf("retained %v left a pending output read", retained)
			}
		})
	}
}

// The hello has succeeded and both copies are blocked. Cancellation must also interrupt a blocked write to Git.
// A clean daemon end releases the same sender without failing the command.
func TestEvsGitRemoteHelperEndsBothCopies(t *testing.T) {
	for _, end := range []string{"cancel", "blocked output", "daemon end"} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			peer, helper := net.Pipe()
			defer peer.Close()
			defer helper.Close()
			stdin, input := io.Pipe()
			defer input.Close()
			output, stdout := io.Pipe()
			defer output.Close()
			done := make(chan int, 1)
			go func() {
				done <- EvsGitRemoteHelper(ctx, &EvsGitRemoteHelperArgs{
					Url: "ur://team.example/id:" + evsTestId("relay").String(),
					Dial: func(context.Context, string, string) (io.ReadWriteCloser, error) {
						return helper, nil
					},
					Stdin: stdin, Stdout: stdout, Stderr: io.Discard,
				})
			}()
			if _, err := io.WriteString(input, "connect git-upload-pack\n0000"); err != nil {
				t.Fatal(err)
			}
			var answer [1]byte
			if _, err := io.ReadFull(output, answer[:]); err != nil || answer[0] != '\n' {
				t.Fatalf("%s connect answer %q, %v", end, answer, err)
			}
			var request [4]byte
			if _, err := io.ReadFull(peer, request[:]); err != nil || string(request[:]) != "0000" {
				t.Fatalf("%s buffered request %q, %v", end, request, err)
			}
			if end == "blocked output" {
				if _, err := io.WriteString(peer, "0000"); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			if end == "daemon end" {
				peer.Close()
			} else {
				cancel()
			}
			synctest.Wait()
			select {
			case code := <-done:
				if (code == 0) != (end == "daemon end") {
					t.Fatalf("%s exit %d", end, code)
				}
			default:
				t.Fatalf("%s left the helper blocked", end)
			}
			if _, err := input.Write(request[:]); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("%s kept reading Git input, %v", end, err)
			}
			if end != "daemon end" {
				if _, err := peer.Read(request[:]); err != io.EOF {
					t.Fatalf("%s left the daemon connected, %v", end, err)
				}
			}
		})
	}
}

// The client stops reading during the real upload-pack advertisement. The child's output and the independent
// stdin copy must both be released before the daemon returns.
func TestEvsServeGitCancelDuringAdvertisement(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	commit := publisher.commit(map[string]string{"README": "local Git relay\n"})
	if _, err := publisher.publish("main", &commit); err != nil {
		t.Fatal(err)
	}
	client := publisher.writer.test.client
	if _, err := NewEvsMounts(client, t.TempDir(), evsTestGitRunner(t)); err != nil {
		t.Fatal(err)
	}
	peer, stream := net.Pipe()
	defer peer.Close()
	defer stream.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- client.ServeGit(ctx, &DaemonGitSession{
			Repo: "id:" + publisher.writer.world.repoId.String(), Service: daemonGitUploadPack, Stream: stream,
		})
	}()
	if err := peer.SetReadDeadline(time.Now().Add(sidecarTestTimeout)); err != nil {
		t.Fatal(err)
	}
	// Leave the ref name and capabilities in the blocked write.
	first := make([]byte, 4+len(commit.String()))
	if _, err := io.ReadFull(peer, first); err != nil || string(first[4:]) != commit.String() {
		t.Fatalf("first advertised commit %q, %v", first, err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, ErrDaemonGitRefused) {
			t.Fatalf("cancelled upload-pack returned %v", err)
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the cancelled service is waiting on the client")
	}
	if _, err := peer.Read(first); err != io.EOF {
		t.Fatalf("the cancelled service left the session open, %v", err)
	}
}
