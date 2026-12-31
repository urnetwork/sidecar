// ur's end of a connection that has packets and messages on it, against one in memory.

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/tunhelper"
)

// ur's end, and the helper's end of the same connection.
func newTestTunHelperPackets(t *testing.T, frameCount int) (*urTunHelperPackets, net.Conn) {
	t.Helper()
	ours, theirs := net.Pipe()
	settings := defaultUrTunSettings()
	settings.HelperFrameCount = frameCount
	packets := newUrTunHelperPackets(ours, bufio.NewReader(ours), settings)
	t.Cleanup(func() {
		packets.Close()
		theirs.Close()
	})
	return packets, theirs
}

func testTunHelperFrame(t *testing.T, texts ...string) []byte {
	t.Helper()
	frame := []byte{}
	for _, text := range texts {
		var ok bool
		if frame, ok = tunhelper.AppendPacket(frame, []byte(text)); !ok {
			t.Fatalf("no room for %q", text)
		}
	}
	return frame
}

func testTunHelperDone(t *testing.T, leftCount int) []byte {
	t.Helper()
	wire, err := tunhelper.Encode(&tunhelper.Done{LeftCount: leftCount})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// Reads as the tun's loop does, count packets at a time, behind 4 bytes.
func readTestTunHelperPackets(t *testing.T, packets *urTunHelperPackets, count int) []string {
	t.Helper()
	bufs, sizes := make([][]byte, count), make([]int, count)
	for i := range bufs {
		bufs[i] = make([]byte, 4+tunhelper.Mtu)
	}
	n, err := packets.Read(bufs, sizes, 4)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for i := range n {
		texts = append(texts, string(bufs[i][4:4+sizes[i]]))
	}
	return texts
}

func TestTunHelperPacketsAndAnswersComeApart(t *testing.T) {
	packets, helper := newTestTunHelperPackets(t, 4)
	go helper.Write(slices.Concat(testTunHelperFrame(t, "one", "two", "three"), testTunHelperDone(t, 7), testTunHelperFrame(t, "four"), testTunHelperDone(t, 8)))
	for _, want := range []int{7, 8} {
		done := &tunhelper.Done{}
		if err := packets.next(done); err != nil || done.LeftCount != want {
			t.Fatalf("the answer %+v, %v", done, err)
		}
	}
	// a frame that a read had no room for goes on at the next, and two frames never run into each other
	for _, want := range [][]string{{"one", "two"}, {"three"}, {"four"}} {
		if got := readTestTunHelperPackets(t, packets, 2); !slices.Equal(got, want) {
			t.Fatalf("read %q, not %q", got, want)
		}
	}
}

// The root cause of a helper that would be given up for lost: an answer behind packets that nobody takes. It comes all
// the same, and the packets that found room are there once somebody does.
func TestTunHelperAnswerPassesPacketsThatNobodyTakes(t *testing.T) {
	const frameCount = 3
	packets, helper := newTestTunHelperPackets(t, frameCount)
	go func() {
		for i := range 10 * frameCount {
			helper.Write(testTunHelperFrame(t, fmt.Sprint(i)))
		}
		helper.Write(testTunHelperDone(t, 9))
	}()
	done := &tunhelper.Done{}
	if err := packets.next(done); err != nil || done.LeftCount != 9 {
		t.Fatalf("the answer %+v, %v", done, err)
	}
	if dropped := packets.droppedCount.Load(); dropped != 9*frameCount {
		t.Fatalf("%d dropped", dropped)
	}
	for i := range frameCount {
		if got := readTestTunHelperPackets(t, packets, 8); !slices.Equal(got, []string{fmt.Sprint(i)}) {
			t.Fatalf("read %q, not %d", got, i)
		}
	}
}

func TestTunHelperPacketsGoOutTogether(t *testing.T) {
	packets, helper := newTestTunHelperPackets(t, 1)
	bufs := [][]byte{}
	for i := range 2*urTunHelperBatchCount + 1 {
		bufs = append(bufs, append([]byte("room"), bytes.Repeat([]byte{byte(i)}, tunhelper.Mtu)...))
	}
	wrote := make(chan error, 1)
	go func() {
		if count, err := packets.Write(bufs, 4); err != nil || count != len(bufs) {
			wrote <- fmt.Errorf("%d written, %v", count, err)
			return
		}
		wrote <- packets.send(&tunhelper.Set{})
	}()
	gotCount, frameCount := 0, 0
	for buffer := make([]byte, tunhelper.FrameMaxByteCount); ; frameCount += 1 {
		body, isPackets, err := tunhelper.ReadFrame(helper, buffer)
		if err != nil {
			t.Fatal(err)
		}
		if !isPackets {
			break
		}
		for 0 < len(body) {
			packet, rest, err := tunhelper.NextPacket(body)
			if err != nil || !bytes.Equal(packet, bufs[gotCount][4:]) {
				t.Fatalf("packet %d is %d bytes, %v", gotCount, len(packet), err)
			}
			gotCount, body = gotCount+1, rest
		}
	}
	if err := <-wrote; err != nil || gotCount != len(bufs) || 4 < frameCount {
		t.Fatalf("%d packets in %d frames, %v", gotCount, frameCount, err)
	}
}

// A close, and the helper's own end, end whoever waits.
func TestTunHelperPacketsEnd(t *testing.T) {
	packets, _ := newTestTunHelperPackets(t, 1)
	ended := make(chan error, 1)
	go func() {
		_, err := packets.Read([][]byte{make([]byte, 64)}, make([]int, 1), 0)
		ended <- err
	}()
	packets.Close()
	select {
	case err := <-ended:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a read goes on")
	}
	// a helper that reads no more is given up
	packets, _ = newTestTunHelperPackets(t, 1)
	packets.writeTimeout = time.Millisecond
	if _, err := packets.Write([][]byte{[]byte("packet")}, 0); err == nil {
		t.Fatal("a packet that nobody read was written")
	}
	if _, err := packets.Read([][]byte{make([]byte, 64)}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the connection goes on after half a frame: %v", err)
	}
	packets, helper := newTestTunHelperPackets(t, 1)
	helper.Close()
	if err := packets.next(&tunhelper.Done{}); err != io.EOF {
		t.Fatalf("the helper's end is %v", err)
	}
}
