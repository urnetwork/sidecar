//go:build !ios_extension && !sidecar_http

// A repository on a git host read at one commit through the person's own connection (DESIGN-COMPUTE §25.8, §36.8, §41.7,
// §41.29): version 2 of git's protocol over smart HTTP, spoken by the daemon itself with the token oauth_git.go sends a
// push with. No git process runs, no credential helper is asked, and no agent calls it.
//
//	allowed  the service's signed rules must list both requests as reads, GET /<owner>/<name>.git/info/refs and POST
//	         /<owner>/<name>.git/git-upload-pack. A definition that does not list the second reads no repository here
//	asked    the objects named, never a branch, and of the history only as many commits as the caller says: a commit with
//	         its trees, whose files a second request names where the host can leave them out, else all of it at once
//	held     each object by the id of its own bytes, so a commit fixes every file below it whatever the host sends
//	bounded  the answer in bytes on disk and the pack in objects, each object by the caller's store
//
// Safe for concurrent use.
package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"slices"
	"strings"
)

// Version 2 of git's protocol (gitprotocol-v2): identifiers.
const (
	serviceGitFetchService           = "git-upload-pack"
	serviceGitFetchVersion           = "2"
	serviceGitFetchAdvertisementType = "application/x-git-upload-pack-advertisement"
	serviceGitFetchRequestType       = "application/x-git-upload-pack-request"
	serviceGitFetchResultType        = "application/x-git-upload-pack-result"
	serviceGitFetchCommand           = "fetch"
	serviceGitFetchPack              = "packfile"
	// The pack's bytes, progress and the host's last words, each line's first byte.
	serviceGitBandPack     = 1
	serviceGitBandProgress = 2
)

// A pack's own types (gitformat-pack): identifiers.
const (
	serviceGitPackOfsDelta = 6
	serviceGitPackRefDelta = 7
)

// The host's pack is none that this device reads.
var ErrServiceGitPack = errors.New("service git: the host sent no pack that can be read")

// What a host can do for a fetch.
type serviceGitReader struct {
	remote *serviceGitRemote
	// It can stop at a depth and leave blobs out.
	shallow bool
	filter  bool
}

// Where a fetch puts what the host sends.
type serviceGitFetchArgs struct {
	wants []EvsGitOid
	// The wants are files' own blobs, not commits.
	files bool
	// Leave the files' bytes out where the host can.
	treesOnly bool
	// How many commits back it goes from a commit wanted, one for the commit alone.
	depth int
	// Holds the answer while it is read, empty and removed by the caller.
	spool serviceGitSpool
	store serviceGitStore
	// Bytes the answer may take and objects its pack may hold.
	maxByteCount   int64
	maxObjectCount int
}

// A temporary file.
type serviceGitSpool interface {
	io.Writer
	io.Reader
	io.Seeker
}

// The caller's objects, each written under the id of its bytes. GitObjectStore is one.
type serviceGitStore interface {
	WriteGitObject(kind string, content []byte) (EvsGitOid, error)
	// Whether an object is here already, asking nobody for it.
	Local(oid EvsGitOid) bool
	ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error)
}

// The arguments of a fetch, as the rules judge it.
func (self *serviceGitRemote) fetchArguments() *serviceCallArguments {
	return &serviceCallArguments{connection: self.label, method: http.MethodPost, path: self.address + "/" + serviceGitFetchService}
}

// The fetch as the policy, the connection's switches and the service's signed rules judge it now.
func (self *serviceGitRemote) judgeFetch(ctx context.Context) (*serviceJudgment, error) {
	judgment, err := self.component.judge(ctx, self.fetchArguments())
	if err != nil {
		return nil, err
	}
	if call := judgment.call; call.Class != ServiceRuleRead || !call.Ruled || call.Feature == "" || call.OwnDefinition {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the service's signed rules do not list its git endpoint as a read")
	}
	return judgment, nil
}

// repository, owner/name, to be read at the git host of entry's connection. Its API hosts are asked in turn, the
// default, an API's own host at most services, last.
func (self *ServiceComponent) gitReader(ctx context.Context, definition *ServiceDefinition, connection *Connection, repository string) (*serviceGitReader, error) {
	narrowed := definition.Narrow(connection.ApiHosts, connection.FeatureNames())
	hosts := slices.DeleteFunc(slices.Clone(narrowed.ApiHosts), func(host string) bool { return host == narrowed.DefaultApiHost })
	if narrowed.DefaultApiHost != "" {
		hosts = append(hosts, narrowed.DefaultApiHost)
	}
	var refused error
	for _, host := range hosts {
		remote := &serviceGitRemote{component: self, label: connection.Label, address: serviceCallScheme + host + "/" + repository + ".git"}
		if _, err := remote.judgeFetch(ctx); err != nil {
			refused = err
			continue
		}
		reader, err := remote.reader(ctx)
		if err == nil {
			return reader, nil
		}
		if !threadHostRefused(err) {
			return nil, err
		}
		refused = err
	}
	if refused == nil {
		refused = serviceRefusal(ServiceCodeRefused, nil, "the connection reaches no git host")
	}
	return nil, refused
}

// Sends one judged read of the protocol, its token refreshed once on a 401.
func (self *serviceGitRemote) ask(ctx context.Context, judgment *serviceJudgment, build func() *serviceGitRequest) (*serviceAnswer, error) {
	component := self.component
	if err := component.disclosed(ctx, judgment.definition, nil); err != nil {
		return nil, err
	}
	request := build()
	access, err := component.token(ctx, judgment, request.arguments, nil)
	if err != nil {
		return nil, err
	}
	defer access.Clear()
	answer, _, err := self.send(ctx, judgment, access, request)
	if err == nil && answer.status == http.StatusUnauthorized {
		client, clientErr := component.client()
		if clientErr != nil {
			return nil, clientErr
		}
		again, refreshErr := client.Unauthorized(ctx, access)
		if refreshErr != nil {
			return nil, refreshErr
		}
		defer again.Clear()
		request = build()
		if err := component.sameCall(ctx, judgment, again, request.arguments); err != nil {
			return nil, err
		}
		answer, _, err = self.send(ctx, judgment, again, request)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case answer.bodyErr != nil:
		return nil, answer.bodyErr
	case answer.tooLarge:
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a repository of more bytes than this device reads")
	case answer.status != http.StatusOK:
		return nil, &threadHostStatusError{Status: answer.status}
	case answer.header.Get("Content-Type") != request.accept:
		// a page of the host's, not its git endpoint
		return nil, &threadHostStatusError{Status: http.StatusUnsupportedMediaType}
	}
	return answer, nil
}

// What the host's git endpoint says it can do.
func (self *serviceGitRemote) reader(ctx context.Context) (*serviceGitReader, error) {
	arguments := &serviceCallArguments{connection: self.label, method: http.MethodGet, path: self.address + "/info/refs", query: "service=" + serviceGitFetchService}
	judgment, err := self.component.judge(ctx, arguments)
	if err != nil {
		return nil, err
	}
	if judgment.call.Class != ServiceRuleRead {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the service's rules do not read its git endpoint")
	}
	answer, err := self.ask(ctx, judgment, func() *serviceGitRequest {
		return &serviceGitRequest{arguments: arguments, accept: serviceGitFetchAdvertisementType, version: serviceGitFetchVersion}
	})
	if err != nil {
		return nil, err
	}
	reader := &serviceGitReader{remote: self}
	return reader, reader.parse(answer.body)
}

// Reads a version 2 advertisement: the version, then one capability a line. A host may put the service's own line and a
// flush before it, as the first version does.
func (self *serviceGitReader) parse(body []byte) error {
	malformed := &threadHostStatusError{Status: http.StatusUnsupportedMediaType}
	lines := NewEvsPktLineReader(bytes.NewReader(body))
	line, err := lines.Next()
	if err == nil && line.Kind == EvsPktLineData && string(line.Text()) == "# service="+serviceGitFetchService {
		if line, err = lines.Next(); err != nil || line.Kind != EvsPktLineFlush {
			return malformed
		}
		line, err = lines.Next()
	}
	if err != nil || line.Kind != EvsPktLineData || string(line.Text()) != "version "+serviceGitFetchVersion {
		return malformed
	}
	fetches := false
	for {
		if line, err = lines.Next(); err != nil {
			return malformed
		}
		if line.Kind == EvsPktLineFlush {
			break
		}
		name, values, _ := strings.Cut(string(line.Text()), "=")
		switch name {
		case serviceGitFetchCommand:
			fetches = true
			features := strings.Fields(values)
			self.shallow, self.filter = slices.Contains(features, "shallow"), slices.Contains(features, "filter")
		case "object-format":
			if values != serviceGitObjectFormat {
				return malformed
			}
		}
	}
	if !fetches {
		return malformed
	}
	return nil
}

// Asks for the objects wanted and what is below them, and writes each into the store. Without its shallow answer a host
// would send a repository's whole history, so none is asked.
func (self *serviceGitReader) fetch(ctx context.Context, args *serviceGitFetchArgs) error {
	if len(args.wants) == 0 {
		return nil
	}
	if !self.shallow || args.maxByteCount <= 0 {
		return serviceRefusal(ServiceCodeRefused, nil, "the host sends no commit without its history")
	}
	words := []string{"command=" + serviceGitFetchCommand, "agent=" + connectUserAgent(), "object-format=" + serviceGitObjectFormat, "", "no-progress"}
	if !args.files {
		words = append(words, fmt.Sprintf("deepen %d", max(args.depth, 1)))
	}
	if args.treesOnly && !args.files && self.filter {
		words = append(words, "filter blob:none")
	}
	for _, want := range args.wants {
		words = append(words, "want "+want.String())
	}
	body := &bytes.Buffer{}
	for _, word := range append(words, "done") {
		line := EvsPktLine{Kind: EvsPktLineData, Payload: []byte(word + "\n")}
		if word == "" {
			line = EvsPktLine{Kind: EvsPktLineDelim}
		}
		encoded, err := line.Encode()
		if err != nil {
			return err
		}
		body.Write(encoded)
	}
	flush, err := EvsPktLine{Kind: EvsPktLineFlush}.Encode()
	if err != nil {
		return err
	}
	body.Write(flush)
	judgment, err := self.remote.judgeFetch(ctx)
	if err != nil {
		return err
	}
	if _, err := self.remote.ask(ctx, judgment, func() *serviceGitRequest {
		return &serviceGitRequest{arguments: self.remote.fetchArguments(), contentType: serviceGitFetchRequestType, accept: serviceGitFetchResultType,
			version: serviceGitFetchVersion, body: bytes.NewReader(body.Bytes()), byteCount: int64(body.Len()), into: args.spool, intoMaxBytes: args.maxByteCount}
	}); err != nil {
		return err
	}
	if _, err := args.spool.Seek(0, io.SeekStart); err != nil {
		return err
	}
	pack, err := newServiceGitPackBand(args.spool)
	if err != nil {
		return err
	}
	return readServiceGitPack(ctx, pack, args.store, args.maxObjectCount)
}

// The pack inside a fetch's answer, its other sections and its progress left out.
type serviceGitPackBand struct {
	lines *EvsPktLineReader
	rest  []byte
	ended bool
}

// Reads on to the pack's section.
func newServiceGitPackBand(answer io.Reader) (*serviceGitPackBand, error) {
	band := &serviceGitPackBand{lines: NewEvsPktLineReader(bufio.NewReader(answer))}
	for first := true; ; {
		line, err := band.lines.Next()
		switch {
		case err != nil || line.Kind == EvsPktLineFlush || line.Kind == EvsPktLineResponseEnd:
			// an ERR line's words are the host's, so they stay out of the error
			return nil, ErrServiceGitPack
		case line.Kind == EvsPktLineDelim:
			first = true
			continue
		case first && string(line.Text()) == serviceGitFetchPack:
			return band, nil
		}
		first = false
	}
}

// See io.Reader.
func (self *serviceGitPackBand) Read(p []byte) (int, error) {
	for len(self.rest) == 0 {
		if self.ended {
			return 0, io.EOF
		}
		line, err := self.lines.Next()
		if err != nil {
			return 0, ErrServiceGitPack
		}
		if line.Kind != EvsPktLineData {
			self.ended = true
			continue
		}
		if len(line.Payload) == 0 {
			return 0, ErrServiceGitPack
		}
		switch line.Payload[0] {
		case serviceGitBandPack:
			self.rest = line.Payload[1:]
		case serviceGitBandProgress:
		default:
			return 0, ErrServiceGitPack
		}
	}
	count := copy(p, self.rest)
	self.rest = self.rest[count:]
	return count, nil
}

// A pack's bytes as they are taken, counted and hashed. Its ReadByte keeps zlib from reading past an entry.
type serviceGitPackReader struct {
	reader *bufio.Reader
	sum    hash.Hash
	offset int64
}

// See io.Reader.
func (self *serviceGitPackReader) Read(p []byte) (int, error) {
	count, err := self.reader.Read(p)
	self.sum.Write(p[:count])
	self.offset += int64(count)
	return count, err
}

// See io.ByteReader.
func (self *serviceGitPackReader) ReadByte() (byte, error) {
	c, err := self.reader.ReadByte()
	if err == nil {
		self.sum.Write([]byte{c})
		self.offset++
	}
	return c, err
}

// The most bytes one object may inflate to, by what git itself keeps whole (GitSettings).
func serviceGitObjectMaxByteCount(settings *GitSettings) int64 {
	return max(settings.FileByteCount, settings.ObjectByteCount)
}

// A delta whose base the pack hasn't shown yet.
type serviceGitPendingDelta struct {
	offset int64
	base   EvsGitOid
	delta  []byte
}

// Writes every object of a version 2 pack into the store, deltas made whole. The pack must hold each delta's base, as one
// that was not asked for thin does. A wrong checksum, a type git has not, more objects than count or a base that is
// nowhere refuses it; what was written until then is held to its own ids and harms nothing.
func readServiceGitPack(ctx context.Context, pack io.Reader, store serviceGitStore, maxObjectCount int) error {
	reader := &serviceGitPackReader{reader: bufio.NewReader(pack), sum: sha1.New()}
	header := [12]byte{}
	if _, err := io.ReadFull(reader, header[:]); err != nil || string(header[:4]) != "PACK" || binary.BigEndian.Uint32(header[4:8]) != 2 {
		return ErrServiceGitPack
	}
	count := binary.BigEndian.Uint32(header[8:12])
	if int64(maxObjectCount) < int64(count) {
		return serviceRefusal(ServiceCodeTooLarge, nil, "a repository of more than %d objects", maxObjectCount)
	}
	limit := serviceGitObjectMaxByteCount(DefaultGitSettings())
	written := map[int64]EvsGitOid{}
	pending := []serviceGitPendingDelta{}
	// whether the delta's base was there
	apply := func(entry serviceGitPendingDelta) (bool, error) {
		if !store.Local(entry.base) {
			return false, nil
		}
		kind, base, err := store.ReadGitObject(ctx, entry.base)
		if err != nil {
			return false, err
		}
		result := &bytes.Buffer{}
		if _, err := EvsGitDeltaApply(bytes.NewReader(base), bytes.NewReader(entry.delta), limit, result, DefaultEvsGitDeltaSettings()); err != nil {
			return false, fmt.Errorf("%w: %w", ErrServiceGitPack, err)
		}
		written[entry.offset], err = store.WriteGitObject(kind, result.Bytes())
		return true, err
	}
	for range count {
		if err := ctx.Err(); err != nil {
			return err
		}
		offset := reader.offset
		kind, size, err := reader.entry()
		if err != nil || limit < size {
			return ErrServiceGitPack
		}
		entry := serviceGitPendingDelta{offset: offset}
		switch kind {
		case serviceGitPackRefDelta:
			if _, err := io.ReadFull(reader, entry.base[:]); err != nil {
				return ErrServiceGitPack
			}
		case serviceGitPackOfsDelta:
			distance, err := reader.distance()
			base, known := written[offset-distance]
			if err != nil || !known {
				// a host that was not told of offset deltas sends none, and one names an entry before its own
				return ErrServiceGitPack
			}
			entry.base = base
		}
		content, err := reader.inflate(size)
		if err != nil {
			return err
		}
		name := map[int]string{1: evsGitCommitKind, 2: evsGitTreeKind, 3: evsGitBlobKind, 4: evsGitTagKind}[kind]
		switch {
		case name != "":
			if written[offset], err = store.WriteGitObject(name, content); err != nil {
				return err
			}
		case kind == serviceGitPackRefDelta || kind == serviceGitPackOfsDelta:
			entry.delta = content
			applied, err := apply(entry)
			if err != nil {
				return err
			}
			if !applied {
				pending = append(pending, entry)
			}
		default:
			return ErrServiceGitPack
		}
	}
	sum := reader.sum.Sum(nil)
	trailer := [sha1.Size]byte{}
	if _, err := io.ReadFull(reader, trailer[:]); err != nil || !bytes.Equal(sum, trailer[:]) {
		return ErrServiceGitPack
	}
	for 0 < len(pending) {
		var left []serviceGitPendingDelta
		for _, entry := range pending {
			applied, err := apply(entry)
			if err != nil {
				return err
			}
			if !applied {
				left = append(left, entry)
			}
		}
		if len(left) == len(pending) {
			return ErrServiceGitPack
		}
		pending = left
	}
	return ctx.Err()
}

// An entry's type and size.
func (self *serviceGitPackReader) entry() (int, int64, error) {
	c, err := self.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	kind, size := int(c>>4)&7, int64(c&15)
	for shift := 4; c&0x80 != 0; shift += 7 {
		if 60 < shift {
			return 0, 0, ErrServiceGitPack
		}
		if c, err = self.ReadByte(); err != nil {
			return 0, 0, err
		}
		size |= int64(c&0x7f) << shift
	}
	return kind, size, nil
}

// How far back an offset delta's base starts.
func (self *serviceGitPackReader) distance() (int64, error) {
	c, err := self.ReadByte()
	if err != nil {
		return 0, err
	}
	distance := int64(c & 0x7f)
	for count := 1; c&0x80 != 0; count++ {
		if 8 < count {
			return 0, ErrServiceGitPack
		}
		if c, err = self.ReadByte(); err != nil {
			return 0, err
		}
		distance = (distance+1)<<7 | int64(c&0x7f)
	}
	return distance, nil
}

// Exactly size bytes of the entry's own stream, and its end.
func (self *serviceGitPackReader) inflate(size int64) ([]byte, error) {
	inflated, err := zlib.NewReader(self)
	if err != nil {
		return nil, ErrServiceGitPack
	}
	content, err := io.ReadAll(io.LimitReader(inflated, size+1))
	if err != nil || int64(len(content)) != size {
		return nil, ErrServiceGitPack
	}
	return content, nil
}
