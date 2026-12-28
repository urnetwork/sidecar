package wire

import (
	"encoding/binary"
	"fmt"
)

// What an engine keeps of the pipe between a file and its app: whether the file holds to the rules, since one that
// doesn't is ended at once, and whether anything is open that it can wait for. The engine passes the frames on as they
// are. Not safe for concurrent use.
type Check struct {
	idStreams     map[uint32]*checkedStream
	nextFileId    uint32
	nextHostId    uint32
	turnOpenCount int
	openLimit     int
}

type checkedStream struct {
	// how much each side may still send
	fileCredit int
	hostCredit int
	fileEnded  bool
	hostEnded  bool
}

// openLimit is how many streams a file may have open, or open without waiting once. It is more than OpenStreamCount, at
// which the app refuses a stream and the file goes on: this ends a file that never reads the refusals.
func NewCheck(openLimit int) *Check {
	return &Check{idStreams: map[uint32]*checkedStream{}, nextFileId: 1, nextHostId: 2, openLimit: openLimit}
}

// The file's goroutines all wait: what it opened till now can be answered.
func (self *Check) Waited() {
	self.turnOpenCount = 0
}

func (self *Check) OpenCount() int {
	return len(self.idStreams)
}

// The file opened stream id.
func (self *Check) Opened(id uint32) error {
	if id%2 != 1 || id < self.nextFileId {
		return fmt.Errorf("%w: stream %d is not a new one", ErrBroken, id)
	}
	self.turnOpenCount += 1
	if self.openLimit < self.turnOpenCount || self.openLimit <= len(self.idStreams) {
		return fmt.Errorf("%w: it went on opening streams and never waited", ErrBroken)
	}
	self.nextFileId = nextStreamId(id)
	self.idStreams[id] = &checkedStream{fileCredit: CreditByteCount, hostCredit: CreditByteCount}
	return nil
}

// Frames of the file's, whole ones.
func (self *Check) FromFile(frames []byte) error {
	return self.frames(frames, true)
}

// Frames of the host's, whole ones.
func (self *Check) FromHost(frames []byte) error {
	return self.frames(frames, false)
}

func (self *Check) frames(frames []byte, isFile bool) error {
	for 0 < len(frames) {
		if len(frames) < frameHeadByteCount {
			return fmt.Errorf("%w: a frame that is cut off", ErrBroken)
		}
		id, byteCount := binary.LittleEndian.Uint32(frames), binary.LittleEndian.Uint32(frames[4:])
		if FrameByteCount < byteCount || len(frames)-frameHeadByteCount < int(byteCount) {
			return fmt.Errorf("%w: a frame of %d bytes that isn't whole", ErrBroken, byteCount)
		}
		content := frames[frameHeadByteCount : frameHeadByteCount+int(byteCount)]
		frames = frames[frameHeadByteCount+int(byteCount):]
		var err error
		if id == 0 {
			err = self.control(content, isFile)
		} else {
			err = self.data(id, len(content), isFile)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The open stream of that number, nil for one that is over.
func (self *Check) stream(id uint32) (*checkedStream, error) {
	stream := self.idStreams[id]
	if stream == nil && (id == 0 || id%2 == 1 && self.nextFileId <= id || id%2 == 0 && self.nextHostId <= id) {
		return nil, fmt.Errorf("%w: stream %d was never opened", ErrBroken, id)
	}
	return stream, nil
}

func (self *Check) data(id uint32, byteCount int, isFile bool) error {
	stream, err := self.stream(id)
	if stream == nil {
		return err
	}
	credit, ended := &stream.hostCredit, &stream.hostEnded
	if isFile {
		credit, ended = &stream.fileCredit, &stream.fileEnded
	}
	if *ended {
		return fmt.Errorf("%w: bytes for stream %d after its end", ErrBroken, id)
	}
	if byteCount == 0 {
		*ended = true
		if stream.fileEnded && stream.hostEnded {
			delete(self.idStreams, id)
		}
		return nil
	}
	if *credit < byteCount {
		return fmt.Errorf("%w: more bytes for stream %d than it has room for", ErrBroken, id)
	}
	*credit -= byteCount
	return nil
}

func (self *Check) control(content []byte, isFile bool) error {
	if len(content) != controlByteCount {
		return fmt.Errorf("%w: a control frame of %d bytes", ErrBroken, len(content))
	}
	kind, id, value := binary.LittleEndian.Uint32(content), binary.LittleEndian.Uint32(content[4:]), binary.LittleEndian.Uint32(content[8:])
	if kind == controlOpen {
		if isFile || id == 0 || id%2 != 0 || id < self.nextHostId {
			return fmt.Errorf("%w: stream %d is not one to open", ErrBroken, id)
		}
		if _, err := self.stream(value); err != nil {
			return err
		}
		self.nextHostId = nextStreamId(id)
		self.idStreams[id] = &checkedStream{fileCredit: CreditByteCount, hostCredit: CreditByteCount}
		return nil
	}
	if kind != controlCredit && kind != controlClose {
		return fmt.Errorf("%w: a control frame of kind %d", ErrBroken, kind)
	}
	stream, err := self.stream(id)
	if stream == nil {
		return err
	}
	if kind == controlClose {
		delete(self.idStreams, id)
		return nil
	}
	// the one who reads gives room to the one who writes
	credit, limit := &stream.fileCredit, RoomByteCount
	if isFile {
		credit, limit = &stream.hostCredit, CreditByteCount
	}
	if value == 0 || uint64(limit-*credit) < uint64(value) {
		return fmt.Errorf("%w: room for %d more bytes on stream %d", ErrBroken, value, id)
	}
	*credit += int(value)
	return nil
}
