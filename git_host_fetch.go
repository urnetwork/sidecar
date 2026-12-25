//go:build !ios_extension && !sidecar_http

// Reading from an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146; gitprotocol-v2,
// gitprotocol-pack for version 0): one session lists the refs and brings one pack.
//
//	asked     a caller names refs, and gitHostFetch asks for the commits this very answer lists them at. The files of
//	          a history that came without them are asked for by id, each only where the device's own store says that a
//	          commit of this repository names it. Nothing else is ever asked for: a host may serve ids of its other
//	          repositories, a private fork's among them, through any repository of the same network
//	have      the commits this worktree fetched from the same repository before, so a host sends what is new
//	files     a version 2 host leaves them out where it can (filter blob:none), and they are read when needed. From any
//	          other host everything comes
//	bounded   the pack is counted as it arrives and ends at TransferByteCount. What is in it is checked by the caller,
//	          object by object (git_pack_index.go)
//	never     another address the host names, for a file, a pack or a bundle: none is asked for and none is followed

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
)

var (
	// A repository whose transfer is past what this device takes.
	ErrGitHostTooBig = errors.New("git: this repository is too big for this device")
	// A ref the host doesn't list.
	ErrGitHostNoRef = errors.New("git: the host has no such branch or tag")
	// An id the host's own commits don't name: it was not asked for.
	ErrGitHostUnlisted = errors.New("git: the repository doesn't name this file")
)

// What a fetch asks for: refs, or files, never both.
type gitHostWant struct {
	// Full names, each one the host listed.
	Refs []string
	// The files' ids, each one named by a tree this repository's fetches brought.
	Files []EvsGitOid
	// The commits the worktree has from this repository, the newest first.
	Have []EvsGitOid
	// The history alone, its files read later, where the host can leave them out.
	WithoutFiles bool
}

// What a fetch brought besides its pack.
type gitHostFetched struct {
	Listed *gitHostRefs
	// The commits or tags asked for, no id twice; none where there was nothing new.
	Oids []EvsGitOid
	// Whether files were asked for, and whether the pack may leave files out.
	Files        bool
	WithoutFiles bool
}

// Counts a transfer, and ends it past its limit.
type gitHostCounted struct {
	reader    io.Reader
	remaining int64
}

// Fails once the host has sent more than the bytes allowed.
func (self *gitHostCounted) Read(p []byte) (int, error) {
	if self.remaining < 0 {
		return 0, ErrGitHostTooBig
	}
	count, err := self.reader.Read(p)
	if self.remaining -= int64(count); self.remaining < 0 {
		return 0, ErrGitHostTooBig
	}
	return count, err
}

// Opens a session, lists the refs, and hands the pack of what choose wants of them to take, which reads it to its end.
// named answers whether a file's id is one this repository's trees name (see the file header).
func gitHostFetch(ctx context.Context, args *gitHostOpenArgs, choose func(listed *gitHostRefs) (*gitHostWant, error), named func(oid EvsGitOid) bool,
	take func(pack io.Reader, fetched *gitHostFetched) error) (*gitHostFetched, error) {
	reading := *args
	reading.Program, reading.Push = gitHostUploadPack, nil
	session, err := gitHostOpen(ctx, &reading)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	packets := newGitHostPacketReader(session, args.Settings)
	listed, err := packets.uploadRefs(session)
	if err != nil {
		return nil, session.failure(ctx, err)
	}
	// nothing more is asked of the host where this ends
	defer gitHostWriteFlush(session)
	want, err := choose(listed)
	if err != nil {
		return nil, err
	}
	fetched := &gitHostFetched{Listed: listed}
	if 0 < len(want.Files) {
		if 0 < len(want.Refs) || !listed.v2 {
			return nil, fmt.Errorf("%w: it doesn't send single files", ErrGitHostProtocol)
		}
		for _, oid := range want.Files {
			if named == nil || !named(oid) {
				return nil, ErrGitHostUnlisted
			}
		}
		fetched.Oids, fetched.Files = want.Files, true
	}
	for _, name := range want.Refs {
		oid := listed.Oid(name)
		if oid == nil {
			return nil, ErrGitHostNoRef
		}
		if !slices.Contains(fetched.Oids, *oid) && !slices.Contains(want.Have, *oid) {
			fetched.Oids = append(fetched.Oids, *oid)
		}
	}
	if len(fetched.Oids) == 0 {
		return fetched, nil
	}
	have := want.Have[:min(len(want.Have), args.Settings.HaveCount)]
	if listed.v2 {
		fetched.WithoutFiles = want.WithoutFiles && len(want.Files) == 0 && listed.canFetch("filter")
		err = gitHostAskV2(session, listed, fetched, have)
	} else {
		err = gitHostAskV0(session, listed, fetched, have)
	}
	if err != nil {
		return nil, session.failure(ctx, err)
	}
	if err := packets.untilPack(listed.v2); err != nil {
		return nil, session.failure(ctx, err)
	}
	pack := &gitHostCounted{reader: &gitHostBandReader{packets: packets, messages: session.messages}, remaining: args.Settings.TransferByteCount}
	if err := take(pack, fetched); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || ctx.Err() != nil {
			return nil, session.failure(ctx, err)
		}
		return nil, err
	}
	return fetched, nil
}

// Asks for a pack by version 2.
func gitHostAskV2(out io.Writer, listed *gitHostRefs, fetched *gitHostFetched, have []EvsGitOid) error {
	command := []string{"command=fetch\n"}
	if listed.can("object-format=" + gitHostObjectFormat) {
		command = append(command, "object-format="+gitHostObjectFormat+"\n")
	}
	arguments := []string{"ofs-delta\n", "no-progress\n"}
	if fetched.WithoutFiles {
		arguments = append(arguments, "filter blob:none\n")
	}
	for _, oid := range fetched.Oids {
		arguments = append(arguments, "want "+oid.String()+"\n")
	}
	for _, oid := range have {
		arguments = append(arguments, "have "+oid.String()+"\n")
	}
	// one buffer, so a request leaves whole and never in a packet a line
	request := &bytes.Buffer{}
	if err := gitHostWriteCommand(request, command, append(arguments, "done\n")); err != nil {
		return err
	}
	_, err := out.Write(request.Bytes())
	return err
}

// Asks for a pack by version 0.
func gitHostAskV0(out io.Writer, listed *gitHostRefs, fetched *gitHostFetched, have []EvsGitOid) error {
	capabilities := ""
	for _, capability := range []string{"side-band-64k", "ofs-delta", "no-progress", "object-format=" + gitHostObjectFormat} {
		if listed.can(capability) {
			capabilities += " " + capability
		} else if capability == "side-band-64k" {
			return fmt.Errorf("%w: a host of a git too old to read from", ErrGitHostProtocol)
		}
	}
	request := &bytes.Buffer{}
	for at, oid := range fetched.Oids {
		line := "want " + oid.String()
		if at == 0 {
			line += capabilities
		}
		if err := gitHostWritePacket(request, line+"\n"); err != nil {
			return err
		}
	}
	gitHostWriteFlush(request)
	for _, oid := range have {
		if err := gitHostWritePacket(request, "have "+oid.String()+"\n"); err != nil {
			return err
		}
	}
	if err := gitHostWritePacket(request, "done\n"); err != nil {
		return err
	}
	_, err := out.Write(request.Bytes())
	return err
}

// Reads a host's answer up to the pack: by version 2 every part before it, by version 0 one line, which says whether
// the host knows a commit that is already here.
func (self *gitHostPacketReader) untilPack(v2 bool) error {
	self.takesMark = v2
	defer func() { self.takesMark = false }()
	for {
		line, flush, err := self.line()
		if err != nil {
			return err
		}
		switch {
		case !v2 && !flush && (line == "NAK" || len(line) == len("ACK ")+2*len(EvsGitOid{}) && line[:4] == "ACK "):
			return nil
		case v2 && !flush && line == "packfile":
			return nil
		case v2 && !flush && line == "shallow-info":
			// the host's own copy may begin somewhere: what it sends is held to be whole all the same
			for !flush {
				if _, flush, err = self.next(); err != nil {
					return err
				}
			}
			if self.marked {
				continue
			}
		}
		return fmt.Errorf("%w: an answer to a fetch", ErrGitHostProtocol)
	}
}
