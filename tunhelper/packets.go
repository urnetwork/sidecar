// The tunnel's packets, where they cross the helper's connection beside the messages: on Windows, whose tunnel has no
// descriptor to hand over (DESIGN.md §17.11.1). A frame of packets is told from a message by the highest bit of its
// length, which no message has. In it lies each packet behind its own length, 2 bytes, big-endian.

package tunhelper

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	// The most bytes of a frame, its header apart: 64 packets of the tunnel's MTU, and room to spare.
	FrameMaxByteCount = 128 * 1024

	packetsBit            = 1 << 31
	packetHeaderByteCount = 2
)

// Puts packet behind those in frame, an empty frame becoming one of packets. False where it has no room for it, or the
// packet is none: the frame is as it was then.
func AppendPacket(frame []byte, packet []byte) ([]byte, bool) {
	byteCount := max(0, len(frame)-headerByteCount) + packetHeaderByteCount + len(packet)
	if len(packet) == 0 || 0xffff < len(packet) || FrameMaxByteCount < byteCount {
		return frame, false
	}
	if len(frame) == 0 {
		frame = append(frame, 0, 0, 0, 0)
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(packet)))
	frame = append(frame, packet...)
	binary.BigEndian.PutUint32(frame, packetsBit|uint32(byteCount))
	return frame, true
}

// Reads one frame into buffer, which has FrameMaxByteCount bytes: packets for NextPacket, or a message for Decode. io.EOF
// is the other end's close between two frames.
func ReadFrame(reader io.Reader, buffer []byte) (body []byte, packets bool, err error) {
	if _, err := io.ReadFull(reader, buffer[:headerByteCount]); err != nil {
		return nil, false, err
	}
	byteCount := binary.BigEndian.Uint32(buffer)
	packets = byteCount&packetsBit != 0
	byteCount &^= packetsBit
	if packets && FrameMaxByteCount < byteCount || !packets && messageMaxByteCount < byteCount {
		return nil, false, errors.New("a frame too long")
	}
	if _, err := io.ReadFull(reader, buffer[:byteCount]); err != nil {
		return nil, false, errors.New("a frame cut short")
	}
	return buffer[:byteCount], packets, nil
}

// The first packet of a frame, and the rest of it.
func NextPacket(packets []byte) (packet []byte, rest []byte, err error) {
	if len(packets) < packetHeaderByteCount {
		return nil, nil, errors.New("a packet cut short")
	}
	end := packetHeaderByteCount + int(binary.BigEndian.Uint16(packets))
	if end == packetHeaderByteCount || len(packets) < end {
		return nil, nil, errors.New("a packet cut short")
	}
	return packets[packetHeaderByteCount:end], packets[end:], nil
}
