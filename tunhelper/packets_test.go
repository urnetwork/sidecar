// Frames of packets: what goes in comes out, and what is none ends the reading.

package tunhelper

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// Every packet of frames, read from one end to the other.
func readTestPackets(t *testing.T, wire []byte) ([][]byte, error) {
	t.Helper()
	reader, buffer, packets := bytes.NewReader(wire), make([]byte, FrameMaxByteCount), [][]byte{}
	for {
		body, isPackets, err := ReadFrame(reader, buffer)
		if err == io.EOF {
			return packets, nil
		}
		if err != nil {
			return packets, err
		}
		if !isPackets {
			t.Fatal("a frame of packets read as a message")
		}
		for 0 < len(body) {
			packet, rest, err := NextPacket(body)
			if err != nil {
				return packets, err
			}
			packets, body = append(packets, bytes.Clone(packet)), rest
		}
	}
}

func TestPacketsGoThere(t *testing.T) {
	sent := [][]byte{{0x45}, bytes.Repeat([]byte{0x60}, Mtu), bytes.Repeat([]byte{7}, 0xffff)}
	frame := []byte{}
	for _, packet := range sent {
		var ok bool
		if frame, ok = AppendPacket(frame, packet); !ok {
			t.Fatalf("no room for %d bytes", len(packet))
		}
	}
	got, err := readTestPackets(t, append(bytes.Clone(frame), frame...))
	if err != nil || len(got) != 2*len(sent) {
		t.Fatalf("%d packets, %v", len(got), err)
	}
	for i := range got {
		if !bytes.Equal(got[i], sent[i%len(sent)]) {
			t.Errorf("packet %d is %d bytes", i, len(got[i]))
		}
	}
}

// A full frame stays whole and readable, and one that begins takes the packet it had no room for.
func TestFrameEndsWhereItIsFull(t *testing.T) {
	packet, frame, count := make([]byte, Mtu), []byte{}, 0
	for {
		next, ok := AppendPacket(frame, packet)
		if !ok {
			break
		}
		frame, count = next, count+1
	}
	if count < 64 || headerByteCount+FrameMaxByteCount < len(frame) {
		t.Fatalf("%d packets in %d bytes", count, len(frame))
	}
	if got, err := readTestPackets(t, frame); err != nil || len(got) != count {
		t.Fatalf("%d of %d packets, %v", len(got), count, err)
	}
	for _, none := range [][]byte{nil, make([]byte, 0x10000)} {
		if frame, ok := AppendPacket(nil, none); ok || 0 < len(frame) {
			t.Errorf("a packet of %d bytes left a frame of %d", len(none), len(frame))
		}
	}
}

// Messages and packets lie between each other on the one connection, and neither is taken for the other.
func TestMessagesAndPacketsAreToldApart(t *testing.T) {
	message, err := Encode(&Hello{Protocol: Protocol, Open: true})
	if err != nil {
		t.Fatal(err)
	}
	frame, _ := AppendPacket(nil, []byte("packet"))
	reader, buffer := bytes.NewReader(append(bytes.Clone(message), frame...)), make([]byte, FrameMaxByteCount)
	body, isPackets, err := ReadFrame(reader, buffer)
	hello := &Hello{}
	if err != nil || isPackets || Decode(body, hello) != nil || !hello.Open {
		t.Fatalf("%q, %v", body, err)
	}
	if _, isPackets, err := ReadFrame(reader, buffer); err != nil || !isPackets {
		t.Fatalf("the packets behind it: %v", err)
	}
	// the end that knows no packets refuses them, as it does any message too long
	if err := Read(bytes.NewReader(frame), hello); err == nil || err == io.EOF {
		t.Fatalf("packets read as a message: %v", err)
	}
}

func TestReadFrameRefusesWhatIsNone(t *testing.T) {
	header := func(byteCount uint32) []byte { return binary.BigEndian.AppendUint32(nil, byteCount) }
	for name, wire := range map[string][]byte{
		"half a header":                   {0x80, 0},
		"packets past the most":           header(packetsBit | FrameMaxByteCount + 1),
		"a message past the most":         header(messageMaxByteCount + 1),
		"packets cut short":               append(header(packetsBit|9), 0, 7, 1),
		"a packet longer than its frame":  append(header(packetsBit|3), 0, 7, 1),
		"a packet of no bytes":            append(header(packetsBit|2), 0, 0),
		"half a packet's length":          append(header(packetsBit|1), 0),
		"a packet, and then half of more": append(header(packetsBit|5), 0, 1, 1, 0, 2),
	} {
		if _, err := readTestPackets(t, wire); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// Whatever arrives, reading ends without a panic, and no packet is longer than what came.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte("\x80\x00\x00\x03\x00\x01E"))
	f.Add([]byte("\x00\x00\x00\x02{}"))
	f.Fuzz(func(t *testing.T, wire []byte) {
		reader, buffer := bytes.NewReader(wire), make([]byte, FrameMaxByteCount)
		for {
			body, _, err := ReadFrame(reader, buffer)
			if err != nil {
				return
			}
			for 0 < len(body) {
				packet, rest, err := NextPacket(body)
				if err != nil {
					break
				}
				if len(packet) == 0 || len(wire) < len(packet) {
					t.Fatalf("a packet of %d bytes out of %d", len(packet), len(wire))
				}
				body = rest
			}
		}
	})
}
