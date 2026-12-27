//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A whole move files the import its repo came by at the destination as the source gives it, under the move's own
// migration, before the repo is activated. Nothing is filed where the source has none, says nothing of one, holds one that
// does not parse, or freed the repo in a run that filed it already; a repo that arrived already and a store that takes none
// stop no move, and any other refusal does.
func TestStorageWholeMoveFilesTheImportItsSourceKeeps(t *testing.T) {
	check := newEvsImportedTestCase(t)
	check.bringBack(t, check.admin)
	imported, moveId := check.site.imported, evsTestId("whole move")
	refuse := func(status int, code protocol.EvsRefusalCode) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) {
			evsTestRefuse(writer, &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: code}})
		}
	}
	take := func(writer http.ResponseWriter, _ *http.Request) {
		reply, _ := proto.Marshal(&protocol.EvsPushReply{})
		writer.Write(reply)
	}
	// a source whose kept import is no EvsImported
	junk := func(writer http.ResponseWriter, _ *http.Request) {
		repoId, refId := check.world.repoId, EvsErasureRefId(check.world.repoId)
		start := EvsChainStart(repoId, refId)
		for _, frame := range []*protocol.EvsReadFrame{
			{Head: &protocol.EvsHeadSummary{RefId: refId.Bytes(), RefKind: protocol.EvsRefKind_EVS_REF_ERASURE, RefMode: protocol.EvsRefMode_EVS_REF_FILE, Chain: start[:]}},
			{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED, Id: repoId.Bytes(), Body: []byte{0xff}}},
			{End: true},
		} {
			encoded, err := EncodeEvsReadFrame(frame)
			if err != nil {
				t.Error(err)
			}
			writer.Write(encoded)
		}
	}
	for _, c := range []struct {
		label string
		// what the source keeps, whether it is one from before imports, and its refusal of the read, nil for none
		imported *protocol.EvsImported
		untold   bool
		source   http.HandlerFunc
		// the destination's answer to the filing
		destination http.HandlerFunc
		files       int
		fails       bool
	}{
		{label: "an import", imported: imported, destination: take, files: 1},
		{label: "a repo that arrived already", imported: imported, destination: refuse(http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND), files: 1},
		{label: "a destination from before this", imported: imported, destination: refuse(http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID), files: 1},
		{label: "a destination that refuses the driver", imported: imported, destination: refuse(http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE), files: 1, fails: true},
		{label: "no import", destination: take},
		{label: "a source from before imports", imported: imported, untold: true, destination: take},
		{label: "a source that freed the repo", imported: imported, source: refuse(http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED), destination: take},
		{label: "an import that does not parse", imported: imported, source: junk, destination: take},
		{label: "a source that refuses the read", imported: imported, source: refuse(http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE), destination: take, fails: true},
	} {
		check.site.serve(nil, c.imported)
		check.site.leaveUntold(c.untold)
		var source http.Handler = check.site
		if c.source != nil {
			source = c.source
		}
		files := 0
		destination := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			files += 1
			if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/"+evsUrlId(check.world.repoId)+"/migrate") ||
				request.URL.Query().Get("migration") != evsUrlId(moveId) {
				t.Errorf("%s: the destination is asked %s %s", c.label, request.Method, request.URL)
			}
			body, _ := io.ReadAll(request.Body)
			filed := &protocol.EvsMigrateRequest{}
			if err := proto.Unmarshal(body, filed); err != nil || !proto.Equal(filed, &protocol.EvsMigrateRequest{Imported: c.imported}) {
				t.Errorf("%s: another import than the source's is filed: %v", c.label, err)
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
			c.destination(writer, request)
		})
		from := evsTestReaderThrough(t, check.world, source, newEvsTestStore(t), check.world.gkm, evsTestId("mover")).client
		into := evsTestReaderThrough(t, check.world, destination, newEvsTestStore(t), check.world.gkm, evsTestId("mover")).client
		if err := carryEvsImported(t.Context(), from, into.Repo(check.world.repoId), moveId); (err != nil) != c.fails {
			t.Errorf("%s: %v", c.label, err)
		}
		if files != c.files {
			t.Errorf("%s: the destination is asked %d times, want %d", c.label, files, c.files)
		}
	}
}
