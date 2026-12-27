// A run's scratch: bytes appended, and read back by offset until the run ends. Evacuation keeps the records it moves
// here (evacuate_resolve.go), and an epoch's copy its moves and its path map (epoch_copy_index.go,
// path_map_read_scratch.go). It holds nothing that isn't in the store too, so a run that is cut off loses nothing with it.
// Its bytes are in a spool file, gone as it is closed (spool_file.go).

package evsservice

// See the file header.
type evacuateSpool struct {
	file spoolFile
	// where the file was made
	place     spoolPlace
	byteCount int64
}

// A new spool in place.
func newEvacuateSpool(place spoolPlace) (*evacuateSpool, error) {
	file, err := openSpoolFile(place)
	if err != nil {
		return nil, err
	}
	return &evacuateSpool{file: file, place: place}, nil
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
