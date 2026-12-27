package cli

// A directory's buffer, which Windows fills with the changes not yet read: 16 KiB, about 200 of them.
const urWorktreeWatchBufferByteCount = 16 * 1024

// Each watched directory is a handle and a buffer: 1,024 of them, 16 MiB in all.
func urWorktreeWatchRoom() (int, bool) {
	return 1024, false
}
