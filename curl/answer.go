package curl

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"syscall"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// What a server answers, read off the wire.
type answerReader struct {
	reader   *bufio.Reader
	settings *Settings
	// How many bytes of heads there were.
	headByteCount int
}

// One answer's head.
type answerHead struct {
	version string
	code    int
	// Each line as it came, with its end, the first and the empty last among them.
	lines []string
	// The headers in order, with their values cut to what they say.
	names  []string
	values []string
}

func (self *answerHead) get(name string) (string, bool) {
	for i, known := range self.names {
		if strings.EqualFold(known, name) {
			return self.values[i], true
		}
	}
	return "", false
}

// The last header of a name, which -w's %header{} doesn't take but %{content_type} does.
func (self *answerHead) last(name string) string {
	value := ""
	for i, known := range self.names {
		if strings.EqualFold(known, name) {
			value = self.values[i]
		}
	}
	return value
}

// Why the bytes ended, in curl's words.
func streamFailure(err error) *Failure {
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return failed(StatusReceive, "Recv failure: Connection reset by peer")
	}
	return failed(StatusReceive, "Recv failure: %s", err)
}

// Reads one head. visit gets each line once it is whole.
func (self *answerReader) head(visit func(head *answerHead, line string) error) (*answerHead, error) {
	head := &answerHead{}
	for {
		line, err := self.line()
		if err != nil && err != io.EOF {
			return nil, streamFailure(err)
		}
		if err == io.EOF && line == "" {
			return nil, failed(StatusEmptyReply, "Empty reply from server")
		}
		self.headByteCount += len(line)
		if self.settings.HeadByteCount < self.headByteCount {
			return nil, failed(StatusReceive, "Too large response headers: %d > %d", self.headByteCount, self.settings.HeadByteCount)
		}
		if len(head.lines) == 0 {
			if failure := head.readStatus(line); failure != nil {
				return nil, failure
			}
		} else if strings.IndexByte(line, 0) != -1 {
			return nil, failed(StatusWeirdReply, "Nul byte in header")
		}
		if err == io.EOF {
			return nil, failed(StatusEmptyReply, "Empty reply from server")
		}
		head.lines = append(head.lines, line)
		isEnd := strings.TrimRight(line, "\r\n") == ""
		if 1 < len(head.lines) && !isEnd {
			if (line[0] == ' ' || line[0] == '\t') && len(head.values) != 0 {
				// a line that begins with a space goes on with the one before
				last := &head.values[len(head.values)-1]
				*last = strings.TrimSpace(*last + " " + strings.TrimSpace(line))
			} else {
				name, value, ok := strings.Cut(line, ":")
				if !ok {
					return nil, failed(StatusWeirdReply, "Header without colon")
				}
				head.names, head.values = append(head.names, strings.TrimRight(name, " \t")), append(head.values, strings.TrimSpace(value))
			}
		}
		if err := visit(head, line); err != nil {
			return nil, err
		}
		if isEnd && 1 < len(head.lines) {
			return head, nil
		}
	}
}

// A line with its end. One that is longer than the most of a head is cut, which the caller sees.
func (self *answerReader) line() (string, error) {
	line := []byte{}
	for {
		part, err := self.reader.ReadSlice('\n')
		line = append(line, part...)
		if err != bufio.ErrBufferFull || self.settings.HeadByteCount < len(line) {
			if err == bufio.ErrBufferFull {
				err = nil
			}
			return string(line), err
		}
	}
}

// Reads the first line: HTTP/1.1 200 OK.
func (self *answerHead) readStatus(line string) *Failure {
	rest, ok := strings.CutPrefix(line, "HTTP/")
	if !ok {
		return failed(StatusUnsupportedProtocol, "Received HTTP/0.9 when not allowed")
	}
	version, rest, _ := strings.Cut(rest, " ")
	rest = strings.TrimLeft(rest, " ")
	if version != "1.0" && version != "1.1" {
		return failed(StatusUnsupportedProtocol, "Unsupported HTTP version in response")
	}
	if len(rest) < 3 || strings.Trim(rest[:3], "0123456789") != "" || 3 < len(rest) && isDigit(rest[3]) {
		return failed(StatusUnsupportedProtocol, "Received HTTP/0.9 when not allowed")
	}
	self.version = version
	self.code, _ = strconv.Atoi(rest[:3])
	if self.code < 100 {
		return failed(StatusUnsupportedProtocol, "Unsupported response code in HTTP response")
	}
	return nil
}

// The body of an answer, whose end is known by its length, its chunks or the connection's end.
type answerBody struct {
	reader *bufio.Reader
	// -1 for what only the connection's end tells.
	length    int64
	left      int64
	isChunked bool
	// The chunks are given as they came, with their sizes.
	isRaw   bool
	isBegun bool
	isEnded bool
	// What of the raw chunks is still to be given.
	pending bytes.Buffer
	// How many bytes of it came.
	byteCount int64
}

func (self *answerBody) Read(buffer []byte) (int, error) {
	if self.isChunked {
		return self.readChunk(buffer)
	}
	if self.length < 0 {
		count, err := self.reader.Read(buffer)
		self.byteCount += int64(count)
		if err != nil && err != io.EOF {
			err = streamFailure(err)
		}
		return count, err
	}
	if self.left == 0 {
		return 0, io.EOF
	}
	count, err := self.reader.Read(buffer[:min(int64(len(buffer)), self.left)])
	self.left -= int64(count)
	self.byteCount += int64(count)
	if err == nil || self.left == 0 {
		return count, nil
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return count, failed(StatusPartial, "end of response with %d bytes missing", self.left)
	}
	return count, streamFailure(err)
}

func (self *answerBody) readChunk(buffer []byte) (int, error) {
	for {
		if 0 < self.pending.Len() {
			count, _ := self.pending.Read(buffer)
			self.byteCount += int64(count)
			return count, nil
		}
		if self.isEnded {
			return 0, io.EOF
		}
		if 0 < self.left {
			count, err := self.reader.Read(buffer[:min(int64(len(buffer)), self.left)])
			self.left -= int64(count)
			self.byteCount += int64(count)
			if 0 < count {
				return count, nil
			}
			if err != nil {
				return 0, chunkFailure(err)
			}
			continue
		}
		if self.isBegun {
			end, err := self.chunkLine()
			if err != nil {
				return 0, err
			}
			if strings.TrimRight(end, "\r\n") != "" {
				return 0, failed(StatusReceive, "Malformed encoding found in chunked-encoding")
			}
		}
		self.isBegun = true
		line, err := self.chunkLine()
		if err != nil {
			return 0, err
		}
		digits := 0
		for digits < len(line) && strings.IndexByte("0123456789abcdefABCDEF", line[digits]) != -1 {
			digits++
		}
		if digits == 0 {
			return 0, failed(StatusReceive, "chunk hex-length char not a hex digit: 0x%x", line[0])
		}
		size, err := strconv.ParseInt(line[:digits], 16, 64)
		if err != nil {
			return 0, failed(StatusReceive, "chunk hex-length longer than 16")
		}
		if self.left = size; size != 0 {
			continue
		}
		// what follows the last chunk: headers, and an empty line
		for {
			line, err := self.chunkLine()
			if err != nil {
				return 0, err
			}
			if strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		self.isEnded = true
	}
}

func (self *answerBody) chunkLine() (string, error) {
	line, err := self.reader.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", failed(StatusReceive, "Malformed encoding found in chunked-encoding")
	}
	if err != nil {
		return "", chunkFailure(err)
	}
	if self.isRaw {
		self.pending.Write(line)
	}
	return string(line), nil
}

func chunkFailure(err error) *Failure {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return failed(StatusPartial, "transfer closed with outstanding read data remaining")
	}
	return streamFailure(err)
}

// Unpacks a body as its Content-Encoding says, the last encoding first.
func unpackBody(body io.Reader, encodings []string, settings *Settings) (io.Reader, error) {
	names := []string{}
	for name := range strings.SplitSeq(strings.ToLower(strings.Join(encodings, ",")), ",") {
		if name = strings.TrimSpace(name); name != "" && name != "identity" && name != "none" {
			names = append(names, name)
		}
	}
	if settings.EncodingCount < len(names) {
		return nil, failed(StatusEncoding, "Reject response due to more than %d content encodings", settings.EncodingCount)
	}
	for i := len(names) - 1; 0 <= i; i-- {
		switch names[i] {
		case "gzip", "x-gzip":
			body = &unpacker{packed: body, open: func(packed io.Reader) (io.Reader, error) { return gzip.NewReader(packed) }}
		case "deflate":
			body = &unpacker{packed: body, open: openDeflate}
		case "br":
			body = &unpacker{packed: body, open: func(packed io.Reader) (io.Reader, error) { return brotli.NewReader(packed), nil }}
		case "zstd":
			body = &unpacker{packed: body, open: func(packed io.Reader) (io.Reader, error) {
				return zstd.NewReader(packed, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(settings.UnpackByteCount)))
			}}
		default:
			return nil, failed(StatusEncoding, "Unrecognized content encoding type. libcurl understands deflate, gzip, br, zstd content encodings.")
		}
	}
	return body, nil
}

// Opens a packed body once there is something of it, so that an empty one stays empty.
type unpacker struct {
	packed io.Reader
	open   func(packed io.Reader) (io.Reader, error)
	plain  io.Reader
}

func (self *unpacker) Read(buffer []byte) (int, error) {
	if self.plain == nil {
		packed := bufio.NewReader(self.packed)
		if _, err := packed.Peek(1); err != nil {
			return 0, err
		}
		plain, err := self.open(packed)
		if err != nil {
			return 0, unpackFailure(err)
		}
		self.plain = plain
	}
	count, err := self.plain.Read(buffer)
	if err != nil && err != io.EOF {
		err = unpackFailure(err)
	}
	return count, err
}

func unpackFailure(err error) error {
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	if errors.Is(err, gzip.ErrHeader) || errors.Is(err, zlib.ErrHeader) {
		return failed(StatusEncoding, "Error while processing content unencoding: incorrect header check")
	}
	text := err.Error()
	for _, name := range []string{"gzip: ", "flate: ", "zlib: ", "brotli: "} {
		text = strings.TrimPrefix(text, name)
	}
	return failed(StatusEncoding, "Error while processing content unencoding: %s", text)
}

// deflate is zlib's format, which some servers leave the frame of out.
func openDeflate(packed io.Reader) (io.Reader, error) {
	reader := packed.(*bufio.Reader)
	first, _ := reader.Peek(2)
	if len(first) == 2 && first[0]&0x0f == 8 && (int(first[0])<<8|int(first[1]))%31 == 0 {
		return zlib.NewReader(reader)
	}
	return flate.NewReader(reader), nil
}

func quoteJson(text string) string {
	quoted := strings.Builder{}
	quoted.WriteByte('"')
	for i := range len(text) {
		b := text[i]
		if at := strings.IndexByte("\\\"\b\f\n\r\t", b); at != -1 {
			quoted.WriteByte('\\')
			quoted.WriteByte("\\\"bfnrt"[at])
		} else if b < ' ' {
			fmt.Fprintf(&quoted, "\\u%04x", b)
		} else {
			quoted.WriteByte(b)
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}
