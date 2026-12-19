// Shared bounded decompression for authenticated aggregate attachments.
package mailreport

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

// One invalid or over-limit attachment invalidates the entire report.
var ErrSmtpReportRefused = errors.New("smtp report refused")

// The encodings supported by the intake.
const (
	Plain = "none"
	Gzip  = "gzip"
	Zip   = "zip"
)

// Everything reader gives, refused once it passes limit. The buffer doubles, capped at the limit and
// one octet, so what a read allocates in all stays under about twice the limit; append alone grows a
// large slice by a quarter, which would allocate about five times it.
func (self *Settings) ReadBounded(reader io.Reader, limit int) ([]byte, error) {
	if self.ReadBytes <= 0 || limit < 0 || limit+1 <= 0 {
		return nil, ErrSmtpReportRefused
	}
	out := make([]byte, 0, min(limit+1, self.ReadBytes))
	for {
		if len(out) == cap(out) {
			grown := make([]byte, len(out), min(2*cap(out), limit+1))
			copy(grown, out)
			out = grown
		}
		// read straight into the buffer, never past one octet over the limit
		n, err := reader.Read(out[len(out):cap(out)])
		out = out[:len(out)+n]
		if limit < len(out) {
			return nil, fmt.Errorf("%w: an attachment inflating past its bound", ErrSmtpReportRefused)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: an attachment that does not inflate", ErrSmtpReportRefused)
		}
	}
}

// Bound both the expanded attachment and the ratio to the compressed input.
func (self *Settings) Inflate(packed []byte, packing string) ([]byte, error) {
	limit := self.InflateBytes
	if limit <= 0 || self.InflateRatio <= 0 {
		return nil, ErrSmtpReportRefused
	}
	if packing != Plain && len(packed) <= limit/self.InflateRatio {
		limit = self.InflateRatio * len(packed)
	}
	switch packing {
	case Plain:
		if limit < len(packed) {
			return nil, fmt.Errorf("%w: an attachment past its bound", ErrSmtpReportRefused)
		}
		return packed, nil
	case Gzip:
		reader, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			return nil, fmt.Errorf("%w: an attachment that is not gzip", ErrSmtpReportRefused)
		}
		defer reader.Close()
		return self.ReadBounded(reader, limit)
	case Zip:
		archive, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
		if err != nil {
			return nil, fmt.Errorf("%w: an attachment that is not zip", ErrSmtpReportRefused)
		}
		if len(archive.File) != 1 || archive.File[0].FileInfo().IsDir() {
			return nil, fmt.Errorf("%w: a zip of other than one file", ErrSmtpReportRefused)
		}
		entry, err := archive.File[0].Open()
		if err != nil {
			return nil, fmt.Errorf("%w: a zip entry that does not open", ErrSmtpReportRefused)
		}
		defer entry.Close()
		return self.ReadBounded(entry, limit)
	}
	return nil, fmt.Errorf("%w: an unknown packing", ErrSmtpReportRefused)
}
