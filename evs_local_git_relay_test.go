//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise both ends of a Git session while the other process still has its input open.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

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
