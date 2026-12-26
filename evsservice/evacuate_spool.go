// A run's scratch: bytes appended, and read back by offset until the run ends. Evacuation keeps the records it moves
// here (evacuate_resolve.go), and an epoch's copy its moves and its path map (epoch_copy_index.go,
// path_map_read_scratch.go). It holds nothing that isn't in the store too, so a run that is cut off loses nothing with it.
//
// Where a program has a temporary directory it is a file there, gone as it is closed (evacuate_spool_disk.go). A
// browser's Worker has none, and an Android app is given one that it can't write: there it is memory
// (evacuate_spool_memory.go), and also a store whose disk is full can still free some.

package evsservice

import "io"

// See the file header.
type evacuateSpool struct {
	file      spoolFile
	byteCount int64
}

// What a spool's bytes are in. Not safe for concurrent use.
type spoolFile interface {
	io.ReaderAt
	io.WriterAt
	// Makes it byteCount long, what is new reading as zeros.
	Truncate(byteCount int64) error
	// Ends it, with everything it holds.
	Close() error
}

// A new spool: in directory where spools are files, the system's temporary directory when empty.
func newEvacuateSpool(directory string) (*evacuateSpool, error) {
	file, err := openSpoolFile(directory)
	if err != nil {
		return nil, err
	}
	return &evacuateSpool{file: file}, nil
}

// Appends recordBytes and gives where they start.
func (self *evacuateSpool) append(recordBytes []byte) (int64, error) {
	offset := self.byteCount
	if _, err := self.file.WriteAt(recordBytes, offset); err != nil {
		return 0, err
	}
	self.byteCount += int64(len(recordBytes))
	return offset, nil
}

// The byteCount bytes at offset.
func (self *evacuateSpool) read(offset int64, byteCount int) ([]byte, error) {
	recordBytes := make([]byte, byteCount)
	if _, err := self.file.ReadAt(recordBytes, offset); err != nil {
		return nil, err
	}
	return recordBytes, nil
}

// Closes the spool, and nothing of it is left.
func (self *evacuateSpool) close() {
	self.file.Close()
}
