//go:build !ios_extension && !sidecar_http

// Strict rotation (DESIGN-COMPUTE §25.7's Strict rotation row, §25.6's refresh, R2-13; D-CONN-4, D-CONN-14; CONN-M13-06).
// A strict provider takes a used token presented again for theft and revokes the grant (RFC 9700 section 4.14; Okta,
// Keycloak, §25.3), and it may spend a token before its answer arrives or the answer's write lands, so each generation
// of a token is presented at most once, and no lapse of time makes presenting it again safe. A ConnectionRefreshAttempt
// is one device's refresh under that rule:
//
//	begin      the token opened first, so an attempt is never written for a token this device cannot open; then the
//	           record's refresh written (a new attempt id of RefreshAttemptIdByteCount random bytes, this device, the
//	           entry and the generation it will present, the time), by a write held to the version read, landing only
//	           while no attempt stands and the entry still holds that generation; only then a note, committed durably
//	           in the device's own state, that it is presenting the token; only then the token presented. After a
//	           crash, an attempt of this device's with no note was never presented, and is presented then
//	answer     the answer's token written as the entry's next generation and refresh cleared (WriteToken, a refresh's,
//	           naming the attempt), only while refresh still names this attempt and the entry holds the generation
//	           presented, again after a lost race; otherwise the answer is late, the person having connected again,
//	           and its tokens are dropped unused. An answer with no new token clears the attempt, and makes a person's
//	           own definition's rotation none (§25.4). Either restores a connection another device gave up meanwhile
//	refused    invalid_grant rejects the connection under the same condition, clearing the attempt, so a late one
//	           leaves a new connection alone; a refused client suspends, as for any definition; any other well-formed
//	           refusal left the token unspent, and ends the attempt as one that never left
//	lost       an answer lost to a timeout, a broken connection, a 5xx or a crash is recovered only within the
//	           definition's grace from the attempt's time, by the attempt's own device, noting the retry first and
//	           presenting the same token once more; with no grace, past it, or after that one try, the connection is
//	           marked rejected for a lost refresh, refresh kept, so the attempt's own answer, should it still come,
//	           restores it (the store's WriteToken)
//	unsent     a request that never left the device, no exit, name or provider answering, presented nothing: the note
//	           says the token is unspent, so the attempt reads as never presented, then the attempt goes and the note with
//	           it, for the next call to begin anew. Where the retry within the grace was the one that never left, its note
//	           says the retry is still to come. Another device may have given the answer up meanwhile: an attempt cleared
//	           with its token unspent restores the connection, as its answer would. A device that lost its network lost the
//	           store with the provider, and cannot clear the attempt then: the note stays, and this device's next call
//	           restores by it a connection given up since
//	call ends  a presentation goes on to its answer's write without the call that asked for it, and an answer the store
//	           does not take yet is offered it again until StrictPresentTimeout (oauth_present.go), so neither a stopped
//	           run nor a moment without evs loses the answer
//	another's  a device that finds another device's attempt presents nothing for that generation: it waits for the
//	           attempt's write, reading the record at each change its watch reports and at least every
//	           StrictAttemptPollInterval, then refreshes with the generation written; past StrictAttemptWait and any
//	           grace since the attempt's time, it marks the connection rejected for a lost refresh, refresh kept
//
// Connecting again writes a new generation and clears refresh (WriteToken, a sign-in's, oauth_flow.go). The notes live
// in the device's own sealed state (SidecarStore, whose Commit is durable), one per attempt, removed once the attempt
// resolves; with no state to note in, no strict refresh is attempted. Barriers: oauth_strict.attempt.after once the
// attempt is written and before its note, oauth_strict.present.before once the note is committed and before the token
// leaves, keyed by the repo's id.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"
)

// A note's names: identifiers.
const (
	connectionStrictNoteFormat uint32 = 1
	connectionStrictNotePrefix        = "strict-"
)

// This device's note of an attempt it is presenting (see the file header).
type connectionStrictNote struct {
	Format     uint32 `json:"format"`
	RepoId     Id     `json:"repo_id"`
	AttemptId  []byte `json:"attempt_id"`
	ClientId   string `json:"client_id"`
	Generation uint64 `json:"generation"`
	// Presented once more within the definition's grace.
	Retried bool `json:"retried"`
	// The attempt ended here with its token unspent, and the record is still to hear of it: it may be presented, as one
	// with no note may. A build from before the field reads a presentation, the closed direction.
	Unspent bool `json:"unspent,omitempty"`
}

// One strict refresh attempt of this device's: the record's refresh it names, and what it refreshes (see the file
// header). Not safe for concurrent use: the client's slot for the connection is held. A plan's renewal (plan_renew.go)
// keeps its attempt and note here too, with no client or service definition: the seam the plan's record takes, which
// changes nothing for a service.
type ConnectionRefreshAttempt struct {
	// nil for a plan's
	client *ConnectionClient
	store  *ConnectionStore
	notes  SidecarStore
	repoId Id
	// nil for a plan's, which has no grace
	definition *ServiceDefinition
	// The attempt as the record holds it.
	Refresh *ConnectionRefresh
	// The note, nil before it is committed.
	note *connectionStrictNote
}

// When the attempt was written, by its device's clock.
func (self *ConnectionRefreshAttempt) At() time.Time {
	return time.UnixMilli(self.Refresh.AtMs)
}

// The note's name in the device's state.
func (self *ConnectionRefreshAttempt) noteName() string {
	return connectionStrictNotePrefix + self.repoId.String() + "-" + hex.EncodeToString(self.Refresh.AttemptId)
}

// The note this device committed for the attempt, nil for none.
func (self *ConnectionRefreshAttempt) readNote() (*connectionStrictNote, error) {
	reader, err := self.notes.Open(self.noteName())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	note := &connectionStrictNote{}
	if err := json.Unmarshal(content, note); err != nil || note.Format != connectionStrictNoteFormat ||
		note.RepoId != self.repoId || !bytes.Equal(note.AttemptId, self.Refresh.AttemptId) {
		return nil, fmt.Errorf("connection client: a strict refresh's note that does not read")
	}
	return note, nil
}

// The attempt's token never left this device (see the file header): whether the attempt had presented none before, its
// note then saying so, so the record's attempt may be cleared.
func (self *ConnectionRefreshAttempt) unsent() (bool, error) {
	if self.note != nil && self.note.Retried {
		note := *self.note
		note.Retried = false
		return false, self.writeNote(&note)
	}
	self.keepUnspent()
	return true, nil
}

// Has the note say that the attempt's token is unspent, until the record's attempt is cleared. One that cannot be written
// goes, which says the same while nobody gives the attempt up.
func (self *ConnectionRefreshAttempt) keepUnspent() {
	if self.note != nil {
		note := *self.note
		note.Retried, note.Unspent = false, true
		if self.writeNote(&note) == nil {
			return
		}
	}
	self.forget()
}

// Whether connection was given up for lost over this attempt, me's own, whose token its note says is unspent: it is good
// as it stands, and clearing the attempt restores it.
func (self *ConnectionRefreshAttempt) givenUpUnspent(connection *Connection, me *deviceSealSelf) bool {
	if connection.State != ConnectionStateRejected || connection.Reason != ConnectionReasonRefreshLost ||
		self.Refresh == nil || self.Refresh.SidecarId != me.SidecarId || !self.current(connection) {
		return false
	}
	note, err := self.readNote()
	return err == nil && note != nil && note.Unspent
}

// Commits note durably: once this returns nil, a power cut keeps it.
func (self *ConnectionRefreshAttempt) writeNote(note *connectionStrictNote) error {
	content, err := json.Marshal(note)
	if err != nil {
		return err
	}
	writer, err := self.notes.Create(self.noteName())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.note = note
	return nil
}

// Removes the note, the attempt resolved. A plan's renewal (plan_renew.go) keeps its attempts here with no
// ConnectionClient: its note's removal is then logged nowhere, and the next attempt's note has its own name.
func (self *ConnectionRefreshAttempt) forget() {
	if err := self.notes.Remove(self.noteName()); err != nil && self.client != nil && self.client.log.V(1).Enabled() {
		self.client.log.Infof("[connections]a resolved attempt's note of %s stays: %v", self.repoId, err)
	}
}

// Whether connection's refresh still names this attempt and its entry the generation presented: the condition every
// write of its answer holds to.
func (self *ConnectionRefreshAttempt) current(connection *Connection) bool {
	refresh := connection.Refresh
	if refresh == nil || !bytes.Equal(refresh.AttemptId, self.Refresh.AttemptId) || refresh.ClientId != self.Refresh.ClientId {
		return false
	}
	entry := connection.Token(self.Refresh.ClientId)
	return entry != nil && entry.Generation == self.Refresh.Generation
}

// A refresh of entry's token under a strict definition (see the file header): the token for one call, or whether the
// record moved so the caller should read it again.
func (self *ConnectionClient) refreshStrict(ctx context.Context, store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition, tokenEntry *ConnectionTokenEntry, me *deviceSealSelf) (*ConnectionAccess, bool, error) {
	notes, err := self.notes()
	if err == nil && notes == nil {
		err = errors.New("no state on this device")
	}
	if err != nil {
		// with nowhere to note an attempt, none is made: presenting without the note could not be recovered
		return nil, false, serviceRefusal(ServiceCodeRefused, err, "a strict connection needs this device's own state to refresh")
	}
	refresh := entry.Connection.Refresh
	switch {
	case refresh == nil:
		return self.beginStrict(ctx, store, notes, entry, definition, tokenEntry, me)
	case refresh.SidecarId == me.SidecarId:
		attempt := &ConnectionRefreshAttempt{client: self, store: store, notes: notes, repoId: entry.RepoId, definition: definition, Refresh: refresh}
		if refresh.ClientId != tokenEntry.ClientId || refresh.Generation != tokenEntry.Generation {
			// an attempt of this device's on a generation that is no longer the entry's: its answer, should it come,
			// is late, so the attempt is cleared and the record read again
			return nil, true, self.clearAttempt(ctx, attempt)
		}
		note, err := attempt.readNote()
		if err != nil {
			return nil, false, err
		}
		if note == nil || note.Unspent {
			// never presented: the device stopped between the attempt's write and its note, or the request did not leave
			note = &connectionStrictNote{Format: connectionStrictNoteFormat, RepoId: entry.RepoId, AttemptId: refresh.AttemptId,
				ClientId: refresh.ClientId, Generation: refresh.Generation}
			if err := attempt.writeNote(note); err != nil {
				return nil, false, err
			}
			return self.presentStrict(ctx, attempt)
		}
		attempt.note = note
		if !note.Retried && self.withinGrace(attempt) {
			// the answer was lost: presented once more, the retry noted first
			retried := *note
			retried.Retried = true
			if err := attempt.writeNote(&retried); err != nil {
				return nil, false, err
			}
			return self.presentStrict(ctx, attempt)
		}
		return nil, false, self.lost(ctx, attempt, nil)
	}
	return self.awaitAttempt(ctx, store, notes, entry, definition)
}

// Whether now is within the definition's grace from the attempt's time.
func (self *ConnectionClient) withinGrace(attempt *ConnectionRefreshAttempt) bool {
	grace := attempt.definition.Rotation.Grace()
	return 0 < grace && self.clock.Now().Before(attempt.At().Add(grace))
}

// A new attempt: the token opened, the attempt written, the note committed, then the token presented.
func (self *ConnectionClient) beginStrict(ctx context.Context, store *ConnectionStore, notes SidecarStore, entry *ConnectionEntry, definition *ServiceDefinition, tokenEntry *ConnectionTokenEntry, me *deviceSealSelf) (*ConnectionAccess, bool, error) {
	// this device can open the token, so the attempt it writes is one it can present
	opened, err := store.Open(ctx, entry.RepoId)
	if err != nil {
		return nil, false, err
	}
	generation := uint64(0)
	if opened.Entry != nil && opened.Entry.ClientId == tokenEntry.ClientId && 0 < len(opened.RefreshToken()) {
		generation = opened.Entry.Generation
	}
	opened.Clear()
	if generation == 0 {
		return nil, true, nil
	}
	attemptId := make([]byte, self.settings.RefreshAttemptIdByteCount)
	if _, err := rand.Read(attemptId); err != nil {
		return nil, false, err
	}
	refresh := &ConnectionRefresh{AttemptId: attemptId, SidecarId: me.SidecarId, ClientId: tokenEntry.ClientId,
		Generation: generation, AtMs: self.clock.Now().UnixMilli()}
	written, err := store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		standing := connection.Token(tokenEntry.ClientId)
		if connection.Refresh != nil || connection.State != ConnectionStateActive || standing == nil || standing.Generation != generation {
			// another device's attempt, or a change: nothing written, the caller reads again
			return nil, nil
		}
		connection.Refresh = refresh
		return connection, nil
	})
	if err != nil {
		return nil, false, err
	}
	if written == nil || written.Connection.Refresh == nil || !bytes.Equal(written.Connection.Refresh.AttemptId, attemptId) {
		return nil, true, nil
	}
	testHookBarrier("oauth_strict.attempt.after", entry.RepoId.String())
	attempt := &ConnectionRefreshAttempt{client: self, store: store, notes: notes, repoId: entry.RepoId, definition: definition, Refresh: refresh}
	note := &connectionStrictNote{Format: connectionStrictNoteFormat, RepoId: entry.RepoId, AttemptId: attemptId,
		ClientId: tokenEntry.ClientId, Generation: generation}
	if err := attempt.writeNote(note); err != nil {
		// nothing presented: the attempt stands, and this device's next call presents it
		return nil, false, err
	}
	return self.presentStrict(ctx, attempt)
}

// What a presentation came to: the token for one call, or whether the record moved so the caller reads it again.
type connectionPresented struct {
	access *ConnectionAccess
	again  bool
	err    error
}

// Presents the attempt's token, its note committed, and takes what comes back, to the answer's write though ctx ends
// first (see the file header).
func (self *ConnectionClient) presentStrict(ctx context.Context, attempt *ConnectionRefreshAttempt) (*ConnectionAccess, bool, error) {
	presented, err := presentStrictToken(ctx, self.presentations, self.clock, self.settings.StrictPresentTimeout, attempt.repoId.String(),
		func(ctx context.Context) *connectionPresented {
			access, again, err := self.presentAttempt(ctx, attempt)
			return &connectionPresented{access: access, again: again, err: err}
		},
		func(presented *connectionPresented) {
			// held in memory for the next call
			if presented.access != nil {
				presented.access.Clear()
			}
		})
	if err != nil {
		return nil, false, err
	}
	return presented.access, presented.again, presented.err
}

// The presentation itself, on its own ctx.
func (self *ConnectionClient) presentAttempt(ctx context.Context, attempt *ConnectionRefreshAttempt) (*ConnectionAccess, bool, error) {
	for {
		testHookBarrier("oauth_strict.present.before", attempt.repoId.String())
		answer, err := self.presentOnce(ctx, attempt)
		if errors.Is(err, errConnectionAttemptMoved) {
			attempt.forget()
			return nil, true, nil
		}
		if ctx.Err() != nil {
			// past StrictPresentTimeout: the attempt and its note stand for this device's next call
			return nil, false, ctx.Err()
		}
		var refusal *connectTokenRefusal
		switch {
		case err == nil:
			return self.answeredStrict(ctx, attempt, answer)
		case errors.As(err, &refusal):
			return self.refusedStrict(ctx, attempt, refusal)
		case errors.Is(err, errConnectTokenLost) && !errors.Is(err, errConnectTokenUnsent):
			if !attempt.note.Retried && self.withinGrace(attempt) {
				retried := *attempt.note
				retried.Retried = true
				if err := attempt.writeNote(&retried); err != nil {
					return nil, false, err
				}
				continue
			}
			return nil, false, self.lost(ctx, attempt, err)
		default:
			return nil, false, self.unsentStrict(ctx, attempt, err)
		}
	}
}

// The attempt's token never left this device for cause (see the file header): the refusal the caller answers, the
// connection as it stood.
func (self *ConnectionClient) unsentStrict(ctx context.Context, attempt *ConnectionRefreshAttempt, cause error) error {
	first, err := attempt.unsent()
	if err == nil && first {
		err = self.clearAttempt(ctx, attempt)
	}
	if err != nil {
		// a note that says less is read as a presentation; an attempt with none, or an unspent one, is presented at the
		// next call, or restores the connection there
		self.log.Warningf("[connections]a strict refresh of %s that never left was not put back: %v", attempt.repoId, err)
	}
	if errors.Is(cause, errConnectTokenUnsent) {
		return serviceRefusal(ServiceCodeUnreachable, cause, "the provider was not reached to refresh")
	}
	return cause
}

// Writes what the attempt's answer changes, offered again every StrictAttemptPollInterval while the store cannot take it,
// until ctx ends: the answer is held here alone. A write the connection itself refuses is not offered again.
func (self *ConnectionClient) writeStrict(ctx context.Context, attempt *ConnectionRefreshAttempt, write func() error) error {
	for {
		err := write()
		if err == nil || connectionWriteRefused(err) || ctx.Err() != nil {
			return err
		}
		if self.log.V(1).Enabled() {
			self.log.Infof("[connections]a strict answer for %s waits for the store: %v", attempt.repoId, err)
		}
		if !strictWriteAgain(ctx, self.clock, self.settings) {
			return err
		}
	}
}

// Waits until a strict answer the store did not take is offered it again: false where ctx ended first.
func strictWriteAgain(ctx context.Context, clock Clock, settings *OauthSettings) bool {
	select {
	case <-clock.After(max(settings.StrictAttemptPollInterval, time.Millisecond)):
	case <-ctx.Done():
	}
	return ctx.Err() == nil
}

// Whether a write's error is the connection's own refusal, which another try answers again: it is gone, this device keeps
// it no more, its service is off, or the write itself does not hold.
func connectionWriteRefused(err error) bool {
	return errors.Is(err, ErrConnectionNotFound) || errors.Is(err, ErrConnectionRefused) || errors.Is(err, ErrConnectionService) ||
		errors.Is(err, ErrConnectionInvalid) || errors.Is(err, errConnectionFormat)
}

// The record moved past the attempt before its token left: another generation, or the attempt cleared.
var errConnectionAttemptMoved = errors.New("connection client: the record moved past the attempt")

// One presentation of the attempt's token, opened for it and cleared after.
func (self *ConnectionClient) presentOnce(ctx context.Context, attempt *ConnectionRefreshAttempt) (*connectTokenAnswer, error) {
	store := attempt.store
	opened, err := store.Open(ctx, attempt.repoId)
	if err != nil {
		return nil, err
	}
	defer opened.Clear()
	if !attempt.current(opened.Connection) || opened.Entry == nil || opened.Entry.ClientId != attempt.Refresh.ClientId ||
		len(opened.RefreshToken()) == 0 {
		return nil, errConnectionAttemptMoved
	}
	entry := &ConnectionEntry{RepoId: opened.RepoId, Connection: opened.Connection, Version: opened.Version}
	session, err := self.Session(store, entry, attempt.definition, attempt.definition.Hosts)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	endpoints, err := self.endpoints(ctx, session, entry, attempt.definition)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", connectGrantRefreshToken)
	form.Set("refresh_token", string(opened.RefreshToken()))
	form.Set("client_id", attempt.Refresh.ClientId)
	if secret := opened.ClientSecret(); 0 < len(secret) {
		form.Set("client_secret", string(secret))
	} else if client := connectionClientById(attempt.definition, attempt.Refresh.ClientId); client != nil && client.ClientSecret != "" {
		form.Set("client_secret", client.ClientSecret)
	}
	return connectTokenPost(ctx, session, endpoints.Token, form, opened.Entry.Scopes, self.settings, self.clock)
}

// The attempt's answer: its new token written as the next generation while the record names the attempt, else
// dropped as late; with no new token, the attempt cleared.
func (self *ConnectionClient) answeredStrict(ctx context.Context, attempt *ConnectionRefreshAttempt, answer *connectTokenAnswer) (*ConnectionAccess, bool, error) {
	defer answer.clear()
	store := attempt.store
	var standing *ConnectionEntry
	// another device had given the connection up, and this answer put it back
	restored := false
	generation := attempt.Refresh.Generation
	if 0 < len(answer.refreshToken) {
		var result *ConnectionWriteTokenResult
		err := self.writeStrict(ctx, attempt, func() (err error) {
			result, err = store.WriteToken(ctx, &ConnectionWriteTokenArgs{
				RepoId:       attempt.repoId,
				ClientId:     attempt.Refresh.ClientId,
				Generation:   attempt.Refresh.Generation,
				Source:       ConnectionTokenRefreshed,
				AttemptId:    attempt.Refresh.AttemptId,
				RefreshToken: answer.refreshToken,
			})
			return err
		})
		if err != nil {
			// the answer is held here alone: the note stands, and recovery is the grace's or a rejection
			return nil, false, err
		}
		attempt.forget()
		if result.Outcome != ConnectionTokenWritten {
			// late: the person connected again, and this answer's tokens are dropped unused
			if self.log.V(1).Enabled() {
				self.log.Infof("[connections]a late strict answer for %s was dropped", attempt.repoId)
			}
			return nil, true, nil
		}
		standing = result.Entry
		generation += 1
		restored = result.Restored
	} else {
		// no new token: the attempt ends, the token good as it is, and a person's own definition's rotation becomes none
		// (§25.4)
		var entry *ConnectionEntry
		update := func(connection *Connection) (*Connection, error) {
			restored = false
			if !attempt.current(connection) || connection.State == ConnectionStateRemoved {
				return nil, nil
			}
			restored = attempt.clear(connection)
			if attempt.definition.Own() {
				after, err := attempt.definition.AfterRefresh(false).Json()
				if err != nil {
					return nil, err
				}
				connection.Service.Definition = after
			}
			return connection, nil
		}
		err := self.writeStrict(ctx, attempt, func() (err error) {
			entry, err = store.Update(ctx, attempt.repoId, update)
			return err
		})
		if err != nil {
			return nil, false, err
		}
		attempt.forget()
		if entry == nil || entry.Connection.Refresh != nil {
			return nil, true, nil
		}
		standing = entry
	}
	if restored {
		self.connector.emit(NewConnectionEvent(ConnectionEventReconnected, standing.Connection))
	}
	if standing.Connection.State != ConnectionStateActive {
		return nil, true, nil
	}
	held := self.hold(connectionHeldKey{repoId: attempt.repoId, clientId: attempt.Refresh.ClientId}, answer.accessToken, answer.expiresIn)
	return &ConnectionAccess{RepoId: attempt.repoId, Connection: standing.Connection, Definition: attempt.definition,
		ClientId: attempt.Refresh.ClientId, ExpiresAt: held.expiresAt, Fresh: true, generation: generation, accessToken: held.accessToken}, false, nil
}

// The attempt's refusal: invalid_grant rejects, a refused client suspends, anything else clears the attempt, each
// only while the record names the attempt (see the file header).
func (self *ConnectionClient) refusedStrict(ctx context.Context, attempt *ConnectionRefreshAttempt, refusal *connectTokenRefusal) (*ConnectionAccess, bool, error) {
	switch refusal.code {
	case connectErrorInvalidGrant:
		defer attempt.forget()
		written := false
		entry, err := attempt.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
			written = false
			if !attempt.current(connection) || connection.State == ConnectionStateRemoved {
				return nil, nil
			}
			connection.Refresh = nil
			connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonInvalidGrant
			written = true
			return connection, nil
		})
		if err != nil {
			return nil, false, err
		}
		if !written {
			// late: a new connection is left alone
			return nil, true, nil
		}
		self.drop(attempt.repoId)
		self.connector.emit(NewConnectionEvent(ConnectionEventRejected, entry.Connection))
		return nil, false, serviceRefusal(ServiceCodeConnectionRejected, nil, "the provider ended the grant: the person must connect again")
	case connectErrorInvalidClient, connectErrorUnauthorizedClient, connectErrorDeletedClient:
		attempt.keepUnspent()
		if err := self.clearAttempt(ctx, attempt); err != nil {
			return nil, false, err
		}
		entry, err := attempt.store.Read(ctx, attempt.repoId)
		if err != nil {
			return nil, false, err
		}
		if err := self.suspend(ctx, attempt.store, entry, attempt.definition); err != nil {
			return nil, false, err
		}
		return nil, false, serviceRefusal(ServiceCodeServiceSuspended, nil, "the provider has stopped URnetwork's app")
	}
	attempt.keepUnspent()
	if err := self.clearAttempt(ctx, attempt); err != nil {
		return nil, false, err
	}
	return nil, false, serviceRefusal(ServiceCodeUnreachable, nil, "the provider refused the refresh (%s)", refusal.code)
}

// Ends the attempt in connection, whose refresh names it, its token unspent (see the file header's unsent and refused
// rows): the login is as good as before the attempt, so one another device gave up for lost serves again. Whether one did.
func (self *ConnectionRefreshAttempt) clear(connection *Connection) bool {
	restored := self.current(connection) && connection.State == ConnectionStateRejected && connection.Reason == ConnectionReasonRefreshLost
	if restored {
		connection.State, connection.Reason = ConnectionStateActive, ""
	}
	connection.Refresh = nil
	return restored
}

// This device's attempt that entry's connection was given up over with its token unspent, which clearAttempt puts back
// (the file header's unsent row); nil for none.
func (self *ConnectionClient) unspentAttempt(store *ConnectionStore, entry *ConnectionEntry, me *deviceSealSelf) *ConnectionRefreshAttempt {
	notes, err := self.notes()
	if err != nil || notes == nil {
		return nil
	}
	attempt := &ConnectionRefreshAttempt{client: self, store: store, notes: notes, repoId: entry.RepoId, Refresh: entry.Connection.Refresh}
	if !attempt.givenUpUnspent(entry.Connection, me) {
		return nil
	}
	return attempt
}

// Clears the record's refresh while it names the attempt, telling of a connection that this put back.
func (self *ConnectionClient) clearAttempt(ctx context.Context, attempt *ConnectionRefreshAttempt) error {
	restored := false
	entry, err := attempt.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
		restored = false
		refresh := connection.Refresh
		if refresh == nil || !bytes.Equal(refresh.AttemptId, attempt.Refresh.AttemptId) {
			return nil, nil
		}
		restored = attempt.clear(connection)
		return connection, nil
	})
	if err != nil {
		return err
	}
	attempt.forget()
	if restored && entry != nil {
		self.connector.emit(NewConnectionEvent(ConnectionEventReconnected, entry.Connection))
	}
	return nil
}

// The attempt's answer lost past recovery: the connection marked rejected for a lost refresh, refresh kept, while the
// record names the attempt; the refusal the caller answers.
func (self *ConnectionClient) lost(ctx context.Context, attempt *ConnectionRefreshAttempt, cause error) error {
	err := self.mark(ctx, attempt.repoId, ConnectionStateRejected, ConnectionReasonRefreshLost, ConnectionEventRejected, func(connection *Connection) bool {
		return attempt.current(connection) && connection.State == ConnectionStateActive
	})
	if err != nil {
		return err
	}
	attempt.forget()
	return serviceRefusal(ServiceCodeConnectionRejected, cause, "a refresh was cut off: the person must connect again")
}

// Another device's attempt stands: waits for its write, reading the record at each change and at least every
// StrictAttemptPollInterval, until it changes (the caller reads it again) or StrictAttemptWait and any grace since the
// attempt's time have passed (rejected for a lost refresh).
func (self *ConnectionClient) awaitAttempt(ctx context.Context, store *ConnectionStore, notes SidecarStore, entry *ConnectionEntry, definition *ServiceDefinition) (*ConnectionAccess, bool, error) {
	attempt := &ConnectionRefreshAttempt{client: self, store: store, notes: notes, repoId: entry.RepoId, definition: definition, Refresh: entry.Connection.Refresh}
	lostAt := attempt.Refresh.lostAt(self.clock.Now(), max(self.settings.StrictAttemptWait, definition.Rotation.Grace()))
	notify := make(chan struct{}, 1)
	if self.watch != nil {
		remove := self.watch(entry.RepoId, func() {
			select {
			case notify <- struct{}{}:
			default:
			}
		})
		defer remove()
	}
	for {
		// read right after subscribing, so a write between the caller's read and the watch is not missed
		read, err := store.Read(ctx, entry.RepoId)
		if err != nil {
			return nil, false, err
		}
		if read.Version != entry.Version {
			return nil, true, nil
		}
		remaining := lostAt.Sub(self.clock.Now())
		if remaining <= 0 {
			// the attempt's write never came: rejected, refresh kept, so its own answer may still restore it
			if err := self.mark(ctx, entry.RepoId, ConnectionStateRejected, ConnectionReasonRefreshLost, ConnectionEventRejected, func(connection *Connection) bool {
				return attempt.current(connection) && connection.State == ConnectionStateActive
			}); err != nil {
				return nil, false, err
			}
			return nil, false, serviceRefusal(ServiceCodeConnectionRejected, nil, "another device's refresh was cut off: the person must connect again")
		}
		wait := remaining
		if poll := self.settings.StrictAttemptPollInterval; 0 < poll && poll < wait {
			wait = poll
		}
		awaited := &HarnessWait{Row: "K-76", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall,
			On: "another device's refresh of this connection", Deadline: self.clock.Now().Add(wait)}
		if err := WaitRegistered(ctx, self.clock, awaited, notify, func() error { return nil }); err != nil {
			return nil, false, err
		}
	}
}
