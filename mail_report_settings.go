//go:build !ios_extension

// Common intake and device bounds for a single report.
package sidecar

// Nonpositive bounds refuse an assessment. Sizes are in bytes.
type MailReportSettings struct {
	// Maximum length of one selected scalar.
	ValueBytes int
	// Maximum overall message header size before MIME parsing.
	HeaderBytes int
	// Maximum number of leaves examined for an attachment.
	MimeParts int
	// Maximum multipart nesting depth.
	MimeDepth int
	// Maximum nesting depth within an aggregate.
	XmlDepth int
	// Initial allocation when reading an attachment.
	ReadBytes int
	// Absolute ceiling for a single expanded attachment.
	InflateBytes int
	// Maximum expanded bytes per compressed byte.
	InflateRatio int
	// Plaintext per chunk of the established sealed report format.
	ChunkBytes int
}

// A reader and the sender must use the same report format and limits.
func DefaultMailReportSettings() *MailReportSettings {
	return &MailReportSettings{
		ValueBytes: 1024, HeaderBytes: 64 * 1024,
		MimeParts: 32, MimeDepth: 8, XmlDepth: 32,
		ReadBytes: 32 * 1024, InflateBytes: 8 * 1024 * 1024, InflateRatio: 100,
		ChunkBytes: 64 * 1024,
	}
}
