//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The files of work an enclave holds, asked for on the person's own management link to it (DESIGN-COMPUTE §36.12,
// §36.13; thread_container_work.go). A request and its answer can be as large as a Drop's archive, so each crosses in
// parts of one RPC line, on a link of its own that carries nothing else: a request's parts in order, the last of which
// runs it, then the answer's from where the first part ended.
package sidecar

import (
	"context"
	"encoding/json"
)

var _ threadEnclaves = (*harnessSidecarThreads)(nil)

// One command: a part of the request, or the place the next part of the answer is read from.
type harnessThreadWorkPart struct {
	Part []byte `json:"part,omitempty"`
	// More of the request follows.
	More bool `json:"more,omitempty"`
	// Set alone, once the request ran.
	From int64 `json:"from,omitempty"`
}

// One part of the answer, and the whole answer's size.
type harnessThreadWorkReply struct {
	Part []byte `json:"part,omitempty"`
	Size int64  `json:"size"`
}

// Sends one part and reads the reply to it.
func (self *HarnessRemoteSession) threadWorkPart(ctx context.Context, part *harnessThreadWorkPart) (*harnessThreadWorkReply, error) {
	command := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcThreadWork)
	if command.SetField("params", part) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, command, HarnessRpcThreadWork)
	if err != nil {
		return nil, err
	}
	reply := &harnessThreadWorkReply{}
	if response == nil || !response.Success || json.Unmarshal(response.Data, reply) != nil {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Has the enclave do one request and answers what it said, at most limit bytes. A request is sent once: where the link
// ends in the middle, whether it was done is for the caller to look at.
func (self *HarnessRemoteSession) threadWork(ctx context.Context, request []byte, partByteCount int, limit int64) ([]byte, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || partByteCount <= 0 || len(request) == 0 {
		return nil, ErrHarnessRpcRefused
	}
	var reply *harnessThreadWorkReply
	for len(request) != 0 {
		part := request[:min(len(request), partByteCount)]
		request = request[len(part):]
		var err error
		if reply, err = self.threadWorkPart(ctx, &harnessThreadWorkPart{Part: part, More: len(request) != 0}); err != nil {
			return nil, err
		}
	}
	size := reply.Size
	if size <= 0 || limit < size {
		return nil, ErrHarnessRpcMalformed
	}
	answer := []byte{}
	for {
		if reply.Size != size || len(reply.Part) == 0 || size < int64(len(answer)+len(reply.Part)) {
			return nil, ErrHarnessRpcMalformed
		}
		answer = append(answer, reply.Part...)
		if int64(len(answer)) == size {
			return answer, nil
		}
		var err error
		if reply, err = self.threadWorkPart(ctx, &harnessThreadWorkPart{From: int64(len(answer))}); err != nil {
			return nil, err
		}
	}
}

// See threadEnclaves.
func (self *harnessSidecarThreads) threadEnclaveHolder(device Id) (bool, bool) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return false, false
	}
	row := follower.Client().State().SidecarRow(device)
	if row == nil || !configRowEnclave(row) {
		return false, false
	}
	return true, row.GetRevokedAt() != 0
}

// See threadEnclaves.
func (self *harnessSidecarThreads) threadEnclaveWork(ctx context.Context, device Id, request []byte, limit int64) ([]byte, error) {
	name, err := self.sidecar.remoteHarnessNameOf(ctx, device)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer self.sidecar.settings.ClockOrReal().AfterFunc(self.settings.ContainerWorkTimeout, cancel)()
	var link *HarnessRemoteSession
	if permit := self.sidecar.ownEnclavePermit(ctx); permit != nil {
		link, err = self.sidecar.openRemoteHarnessAs(ctx, permit, name, Id{})
	} else {
		link, err = self.sidecar.ManageRemoteHarness(ctx, name)
	}
	if err != nil {
		return nil, err
	}
	defer link.Close()
	return link.threadWork(ctx, request, self.settings.ContainerPartByteCount, limit)
}
