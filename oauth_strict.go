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
//	           own definition's rotation none (§25.4)
//	refused    invalid_grant rejects the connection under the same condition, clearing the attempt, so a late one
//	           leaves a new connection alone; a refused client suspends, as for any definition; any other well-formed
//	           refusal left the token unspent, and clears the attempt under the same condition
//	lost       an answer lost to a timeout, a broken connection, a 5xx or a crash is recovered only within the
//	           definition's grace from the attempt's time, by the attempt's own device, noting the retry first and
//	           presenting the same token once more; with no grace, past it, or after that one try, the connection is
//	           marked rejected for a lost refresh, refresh kept, so the attempt's own answer, should it still come,
//	           restores it (the store's WriteToken). A canceled call is a crash's stand-in: the attempt and its note
//	           stand, and the device's next call recovers it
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
		if note == nil {
			// never presented: the device stopped between the attempt's write and its note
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

// Presents the attempt's token, its note committed, and takes what comes back (see the file header).
func (self *ConnectionClient) presentStrict(ctx context.Context, attempt *ConnectionRefreshAttempt) (*ConnectionAccess, bool, error) {
	for {
		testHookBarrier("oauth_strict.present.before", attempt.repoId.String())
		answer, err := self.presentOnce(ctx, attempt)
		if errors.Is(err, errConnectionAttemptMoved) {
			attempt.forget()
			return nil, true, nil
		}
		if ctx.Err() != nil {
			// the caller went away: the attempt and its note stand for this device's next call
			return nil, false, ctx.Err()
		}
		var refusal *connectTokenRefusal
		switch {
		case err == nil:
			return self.answeredStrict(ctx, attempt, answer)
		case errors.As(err, &refusal):
			return self.refusedStrict(ctx, attempt, refusal)
		case errors.Is(err, errConnectTokenLost):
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
			return nil, false, err
		}
	}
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
	if 0 < len(answer.refreshToken) {
		result, err := store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId:       attempt.repoId,
			ClientId:     attempt.Refresh.ClientId,
			Generation:   attempt.Refresh.Generation,
			Source:       ConnectionTokenRefreshed,
			AttemptId:    attempt.Refresh.AttemptId,
			RefreshToken: answer.refreshToken,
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
	} else {
		// no new token: the attempt ends, and a person's own definition's rotation becomes none (§25.4)
		entry, err := store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
			if !attempt.current(connection) {
				return nil, nil
			}
			connection.Refresh = nil
			if attempt.definition.Own() {
				after, err := attempt.definition.AfterRefresh(false).Json()
				if err != nil {
					return nil, err
				}
				connection.Service.Definition = after
			}
			return connection, nil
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
	if standing.Connection.State != ConnectionStateActive {
		return nil, true, nil
	}
	held := self.hold(connectionHeldKey{repoId: attempt.repoId, clientId: attempt.Refresh.ClientId}, answer.accessToken, answer.expiresIn)
	return &ConnectionAccess{RepoId: attempt.repoId, Connection: standing.Connection, Definition: attempt.definition,
		ClientId: attempt.Refresh.ClientId, ExpiresAt: held.expiresAt, Fresh: true, accessToken: held.accessToken}, false, nil
}

// The attempt's refusal: invalid_grant rejects, a refused client suspends, anything else clears the attempt, each
// only while the record names the attempt (see the file header).
func (self *ConnectionClient) refusedStrict(ctx context.Context, attempt *ConnectionRefreshAttempt, refusal *connectTokenRefusal) (*ConnectionAccess, bool, error) {
	defer attempt.forget()
	switch refusal.code {
	case connectErrorInvalidGrant:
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
	if err := self.clearAttempt(ctx, attempt); err != nil {
		return nil, false, err
	}
	return nil, false, serviceRefusal(ServiceCodeUnreachable, nil, "the provider refused the refresh (%s)", refusal.code)
}

// Clears the record's refresh while it names the attempt.
func (self *ConnectionClient) clearAttempt(ctx context.Context, attempt *ConnectionRefreshAttempt) error {
	_, err := attempt.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
		refresh := connection.Refresh
		if refresh == nil || !bytes.Equal(refresh.AttemptId, attempt.Refresh.AttemptId) {
			return nil, nil
		}
		connection.Refresh = nil
		return connection, nil
	})
	if err == nil {
		attempt.forget()
	}
	return err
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
	lostAt := attempt.At().Add(max(self.settings.StrictAttemptWait, definition.Rotation.Grace()))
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
