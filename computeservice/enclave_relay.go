// Opaque in-process C3 relay. Only the token hash lives here. Each
// transit buffer is delivered once and discarded at the deadline even
// when both network peers depart.
package computeservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The two lookup keys share a lock with token expiry and handoff.
type enclaveRelay struct {
	lock   sync.Mutex
	rooms  map[EnclaveIncarnation]*enclaveTransit
	tokens map[[sha256.Size]byte]*enclaveTransit
}

// No client keys, decoded evidence or admission plaintext here.
type enclaveTransit struct {
	ref                              EnclaveIncarnation
	token                            [sha256.Size]byte
	bootstrapHash                    [sha256.Size]byte
	bootstrap, nonce, answer, sealed []byte
	offered, verified, polling       bool
	// when its sponsor first asked, and whether the answer went to the sponsor
	asked   time.Time
	taken   bool
	changed chan struct{}
	stop    func() bool
}

// Enforce §14.6's upper bound independently of any longer VM startup
// timeout. Late provider dispatch cannot extend a token's life.
func (self *enclaveRelay) begin(clock sidecar.Clock, ref EnclaveIncarnation, token, bootstrap []byte) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	hash := sha256.Sum256(token)
	if !ref.valid() || len(bootstrap) == 0 || len(token) == 0 || self.rooms[ref] != nil || self.tokens[hash] != nil {
		return false
	}
	room := &enclaveTransit{ref: ref, token: hash, bootstrapHash: sha256.Sum256(bootstrap), bootstrap: bytes.Clone(bootstrap), changed: make(chan struct{})}
	if self.rooms == nil {
		self.rooms = map[EnclaveIncarnation]*enclaveTransit{}
		self.tokens = map[[sha256.Size]byte]*enclaveTransit{}
	}
	self.rooms[ref] = room
	self.tokens[hash] = room
	room.stop = clock.AfterFunc(enclaveRelayLifetime, func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.rooms[ref] == room {
			self.erase(room)
		}
	})
	return true
}

// Under the relay lock, release any waiter and clear all buffered data.
func (self *enclaveRelay) erase(room *enclaveTransit) {
	delete(self.rooms, room.ref)
	delete(self.tokens, room.token)
	clear(room.bootstrap)
	clear(room.nonce)
	clear(room.answer)
	clear(room.sealed)
	close(room.changed)
}

// A terminal transition ends the isolated transport immediately.
func (self *enclaveRelay) close(ref EnclaveIncarnation) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if room := self.rooms[ref]; room != nil {
		room.stop()
		self.erase(room)
	}
}

// Called while locked after each change, including a nonce arrival.
func (self *enclaveTransit) signal() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Match the authenticated VM token and the id in the URL. Never use
// bearer material as a room name, a path or a logging field.
func (self *enclaveRelay) poller(id sidecar.Id, token string) *enclaveTransit {
	self.lock.Lock()
	defer self.lock.Unlock()
	room := self.tokens[sha256.Sum256([]byte(token))]
	if room == nil || room.ref.EnclaveId != id || room.polling {
		return nil
	}
	room.polling = true
	return room
}

// The private VM route only answers a pending challenge or hands off
// one approved ciphertext. Nothing the VM posts can mark a room ready.
func (self *EnclaveBroker) exchange(req *ComputeRequest, id sidecar.Id) {
	raw := req.Http.Header.Values(computeAuthorizationHeader)
	if len(raw) != 1 {
		req.RefuseCode(ComputeRefusalUnauthenticated)
		return
	}
	token, ok := strings.CutPrefix(raw[0], computeBearerPrefix)
	if !ok || token == "" {
		req.RefuseCode(ComputeRefusalUnauthenticated)
		return
	}
	r := &self.relay
	room := r.poller(id, token)
	if room == nil {
		req.RefuseCode(ComputeRefusalUnauthenticated)
		return
	}
	defer func() { r.lock.Lock(); room.polling = false; r.lock.Unlock() }()
	post := &protocol.EnclaveVmEvidencePost{}
	if !enclaveBody(req, post) {
		return
	}
	row, err := self.rooms.Read(req.Ctx, room.ref)
	if err != nil || row == nil || row.BootstrapSha256 != room.bootstrapHash || row.VmGone || row.VmId == "" {
		req.Unavailable()
		return
	}
	if row.State == enclaveCreating {
		if len(post.Nonce) != 0 || len(post.Answer) != 0 {
			req.RefuseCode(ComputeRefusalInvalid)
			return
		}
		row, err = self.rooms.Transition(req.Ctx, room.ref, enclaveAttesting)
		if err != nil || row == nil {
			req.Unavailable()
			return
		}
	}
	if row.State != enclaveAttesting && row.State != enclaveProvisioned {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	r.lock.Lock()
	if r.rooms[room.ref] != room || (len(post.Nonce) != 0 || len(post.Answer) != 0) &&
		(!room.offered || room.taken || len(room.answer) != 0 || len(post.Answer) == 0 || !bytes.Equal(post.Nonce, room.nonce)) {
		r.lock.Unlock()
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if len(post.Answer) != 0 {
		room.answer = post.Answer
		room.signal()
	}
	r.lock.Unlock()
	self.poll(req, room)
}

// Hold a single poll, bounded by the configured response interval.
// Claim a bundle once, and enter joining before releasing it.
func (self *EnclaveBroker) poll(req *ComputeRequest, room *enclaveTransit) {
	r := &self.relay
	timeout := self.rooms.clock.After(self.rooms.settings.Enclave.EvidencePollTimeout)
	for {
		r.lock.Lock()
		if r.rooms[room.ref] != room {
			r.lock.Unlock()
			req.RefuseCode(ComputeRefusalScope)
			return
		}
		poll := &protocol.EnclaveVmEvidencePoll{}
		switch {
		case len(room.bootstrap) > 0:
			poll.Bootstrap = room.bootstrap
			room.bootstrap = nil
			room.signal()
		case len(room.nonce) > 0 && !room.offered:
			poll.Nonce = bytes.Clone(room.nonce)
			room.offered = true
		case len(room.sealed) > 0:
			poll.SealedBundle = room.sealed
			room.sealed = nil
			room.stop()
			r.erase(room)
		default:
			changed := room.changed
			r.lock.Unlock()
			select {
			case <-req.Ctx.Done():
				req.Unavailable()
				return
			case <-timeout:
				req.write(http.StatusNoContent, "", nil, nil)
				return
			case <-changed:
				continue
			}
		}
		r.lock.Unlock()
		if len(poll.SealedBundle) > 0 {
			defer clear(poll.SealedBundle)
			row, err := self.rooms.Transition(req.Ctx, room.ref, enclaveJoining)
			if err != nil || row == nil || row.State != enclaveJoining {
				req.Unavailable()
				return
			}
		}
		req.Reply(poll)
		return
	}
}

// §14.6 compute-5's fixed maximum time in transit.
const enclaveRelayLifetime = 10 * time.Minute

// Hold one sponsor nonce, not a queue of requests. A room may take minutes
// to boot, longer than one answer may take on its way, so each ask is held
// for EvidencePollTimeout and then answered empty, and the sponsor asks for
// the same nonce again. Re-read current scope, token revocation and
// incarnation before releasing opaque bytes.
func (self *EnclaveBroker) evidence(req *ComputeRequest, row *EnclaveRecord) {
	raw, ok := strings.CutPrefix(req.Http.URL.RawQuery, "nonce=")
	nonce, err := hex.DecodeString(raw)
	if !ok || err != nil || raw != hex.EncodeToString(nonce) ||
		sidecar.CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.rooms.settings.Enclave.Formats) != nil {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if req.Caller.SidecarId != row.SponsorSidecarId || (row.State != enclaveCreating && row.State != enclaveAttesting) || row.VmGone {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	r := &self.relay
	r.lock.Lock()
	room := r.rooms[row.Ref]
	if room == nil || room.bootstrapHash != row.BootstrapSha256 || room.nonce != nil && !bytes.Equal(room.nonce, nonce) {
		r.lock.Unlock()
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	if room.nonce == nil {
		room.nonce, room.asked = nonce, self.rooms.clock.Now()
		room.signal()
	}
	hold := self.rooms.settings.Enclave.EvidencePollTimeout
	remaining := room.asked.Add(self.rooms.settings.Enclave.AttestingTimeout).Sub(self.rooms.clock.Now())
	timeout := self.rooms.clock.After(min(hold, remaining))
	for len(room.answer) == 0 {
		if room.taken {
			// another ask for the nonce had the one answer
			r.lock.Unlock()
			req.RefuseCode(ComputeRefusalScope)
			return
		}
		changed := room.changed
		r.lock.Unlock()
		select {
		case <-req.Ctx.Done():
			req.Unavailable()
			return
		case <-timeout:
			if remaining <= hold {
				self.unanswered(req, row, room)
				return
			}
			req.write(http.StatusOK, computeContentTypeProtobuf, nil, nil)
			return
		case <-changed:
		}
		r.lock.Lock()
		if r.rooms[row.Ref] != room {
			r.lock.Unlock()
			self.unanswered(req, row, room)
			return
		}
	}
	answer := room.answer
	room.answer, room.taken = nil, true
	room.signal()
	r.lock.Unlock()
	defer clear(answer)
	current, err := self.records.latestEnclave(req.Ctx, row.Ref.NetworkId, row.Ref.EnclaveId)
	if err != nil || current == nil || current.Ref != row.Ref || current.State != enclaveAttesting || current.VmGone ||
		current.BootstrapSha256 != room.bootstrapHash || current.SponsorSidecarId != req.Caller.SidecarId || !self.permit(req, current, nil) {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	if !req.checkRevocation() {
		return
	}
	r.lock.Lock()
	live := r.rooms[row.Ref] == room
	if live {
		room.verified = true
	}
	r.lock.Unlock()
	if !live {
		req.Unavailable()
		return
	}
	req.write(http.StatusOK, computeContentTypeProtobuf, nil, answer)
}

// A room that never answered its sponsor can't be verified anymore, so it
// ends as failed before the sponsor hears of it. The sponsor's own stop, which
// follows, would leave a room that never booted as an ordinary stopped one.
func (self *EnclaveBroker) unanswered(req *ComputeRequest, row *EnclaveRecord, room *enclaveTransit) {
	r := &self.relay
	r.lock.Lock()
	taken := room.taken
	r.lock.Unlock()
	if taken {
		// the room did answer, another ask of its sponsor's for the same nonce
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	// One that already ended keeps its state, and one that can't end now is
	// left to the sponsor's stop and to its state's timeout.
	_, _ = self.rooms.Transition(req.Ctx, row.Ref, enclaveFailed)
	req.Unavailable()
}

// The same device must verify the exact incarnation, then report its
// independently observed join. These are two disjoint posts.
func (self *EnclaveBroker) provision(req *ComputeRequest, row *EnclaveRecord) {
	body := &protocol.EnclaveProvisionRequest{}
	if !enclaveBody(req, body) {
		return
	}
	if body.Incarnation != row.Ref.Incarnation || !bytes.Equal(body.BootstrapSha256, row.BootstrapSha256[:]) ||
		(len(body.SealedBundle) > 0) == (body.Ready != nil) {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if req.Caller.SidecarId != row.SponsorSidecarId || row.VmGone || !self.permit(req, row, body.Ready) {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	if report := body.Ready; report != nil {
		// a born incarnation has no device to provision it, so its own report joins it (enclave_mcp_agent.go)
		born, err := self.rooms.bornReport(req.Ctx, req.Caller, row.Ref)
		if err != nil {
			req.Unavailable()
			return
		}
		// a running incarnation's report counts again only while it ends a replacement
		replacing, err := self.rooms.replacing(req.Ctx, row.Ref)
		if err != nil {
			req.Unavailable()
			return
		}
		if row.State != enclaveJoining && !born && !(replacing && row.State == enclaveRunning) || report.Role != row.Role ||
			row.Role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && (report.MailReceiverUp || report.SearchUp) ||
			row.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && (report.HostKeyVerified || report.HarnessServing || report.CardsTakenOver) {
			req.RefuseCode(ComputeRefusalInvalid)
			return
		}
		updated, err := self.rooms.Ready(req.Ctx, req.Caller, EnclaveReadinessReport{Ref: row.Ref, BootstrapSha256: row.BootstrapSha256,
			Role: report.Role, HostKeyVerified: report.HostKeyVerified, Health: sidecar.EnclaveReadiness{HarnessServing: report.HarnessServing,
				CardsTakenOver: report.CardsTakenOver, MailReceiverUp: report.MailReceiverUp, SearchUp: report.SearchUp}})
		if err != nil || updated == nil || updated.State != enclaveRunning {
			req.RefuseCode(ComputeRefusalScope)
			return
		}
		if born {
			// no sealed bundle ends a born room's relay
			self.relay.close(row.Ref)
		}
		if replacing {
			if err := self.rooms.agentReports.replaced(req.Ctx, row.Ref); err != nil {
				// the successor runs beside the one it replaces, and both are charged until the replacement ends. The
				// refusal has the running incarnation report it again, which finishes it
				req.engine.log.Warningf("[compute] an MCP enclave's replacement needs another report: %v", err)
				req.Unavailable()
				return
			}
		}
		req.Reply(self.view(req.Ctx, updated))
		return
	}
	r := &self.relay
	r.lock.Lock()
	room := r.rooms[row.Ref]
	allowed := room != nil && row.State == enclaveAttesting && room.verified && room.bootstrapHash == row.BootstrapSha256
	if allowed {
		room.verified = false
	}
	r.lock.Unlock()
	if !allowed {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	updated, err := self.rooms.Transition(req.Ctx, row.Ref, enclaveProvisioned)
	if err != nil || updated == nil || updated.State != enclaveProvisioned {
		req.Unavailable()
		return
	}
	r.lock.Lock()
	live := r.rooms[row.Ref] == room
	if live {
		room.sealed = body.SealedBundle
		room.signal()
	}
	r.lock.Unlock()
	if !live {
		req.Unavailable()
		return
	}
	req.Reply(self.view(req.Ctx, updated))
}
