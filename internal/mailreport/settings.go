// Common intake and device bounds for a single report.
package mailreport

// Nonpositive bounds refuse an assessment. Sizes are in bytes.
type Settings struct {
	// Maximum length of one selected scalar and the overall message header.
	ValueBytes  int
	HeaderBytes int
	// Maximum number of leaves and depth of message and XML nesting.
	MimeParts int
	MimeDepth int
	XmlDepth  int
	// Initial read allocation, absolute expanded size and expansion factor.
	ReadBytes    int
	InflateBytes int
	InflateRatio int
	// Plaintext per chunk of the established sealed report format.
	ChunkBytes int
}

// A reader and the sender must use the same report format and limits.
func DefaultSettings() *Settings {
	return &Settings{
		ValueBytes: 1024, HeaderBytes: 64 * 1024,
		MimeParts: 32, MimeDepth: 8, XmlDepth: 32,
		ReadBytes: 32 * 1024, InflateBytes: 8 * 1024 * 1024, InflateRatio: 100,
		ChunkBytes: 64 * 1024,
	}
}
