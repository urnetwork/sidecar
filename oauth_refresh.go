//go:build !ios_extension && !sidecar_http

// A refresh under a definition whose rotation is none or rotating (DESIGN-COMPUTE §25.7's Refresh row, §25.6's
// Write-back row; R-CONN-4, D-CONN-4; CONN-M13-06): the refresh token this device opens, presented at the token
// endpoint through the connection's exit (§25.8). Neither kind's provider takes a used token for theft, Google's never
// rotating and Microsoft's leaving its old tokens valid (§25.3), so a refresh whose answer is lost is simply asked again
// at the next call, and the connection's record is not touched by it.
//
//   - An answer with a new refresh token writes it as its entry's next generation before the new access token is used
//     (ConnectionStore.WriteToken, a refresh's): a rotating one only once the stored token is RotatingWriteBackAge old,
//     a none one whenever it comes. Whatever the store decides, written, kept, or another device's newer generation
//     standing, the access token may be used, since every token involved stays valid at a provider of these kinds;
//     only a write that fails leaves it unused, the stored token still the one to refresh with.
//   - invalid_grant rejects the connection while it holds the token presented, a refused client suspends the service's
//     (ConnectionClient.refreshRefused).
//
// The refresh token is opened for the request alone and cleared after; the access token is held in memory only
// (oauth_client.go). Safe for concurrent use: the caller holds the connection's slot.

package sidecar

import (
	"context"
	"net/url"
)

// A refresh of entry's token under a none or rotating definition (see the file header): the token for one call, or
// whether the record moved under it so the caller should read it again.
func (self *ConnectionClient) refreshPlain(ctx context.Context, store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition, tokenEntry *ConnectionTokenEntry) (*ConnectionAccess, bool, error) {
	opened, err := store.Open(ctx, entry.RepoId)
	if err != nil {
		return nil, false, err
	}
	defer opened.Clear()
	if opened.Entry == nil || opened.Entry.ClientId != tokenEntry.ClientId || len(opened.RefreshToken()) == 0 {
		// the record moved between the read and the open
		return nil, true, nil
	}
	session, err := self.Session(store, entry, definition, definition.Hosts)
	if err != nil {
		return nil, false, err
	}
	defer session.Close()
	endpoints, err := self.endpoints(ctx, session, entry, definition)
	if err != nil {
		return nil, false, err
	}
	form := url.Values{}
	form.Set("grant_type", connectGrantRefreshToken)
	form.Set("refresh_token", string(opened.RefreshToken()))
	form.Set("client_id", tokenEntry.ClientId)
	if secret := opened.ClientSecret(); 0 < len(secret) {
		form.Set("client_secret", string(secret))
	} else if client := connectionClientById(definition, tokenEntry.ClientId); client != nil && client.ClientSecret != "" {
		form.Set("client_secret", client.ClientSecret)
	}
	answer, err := connectTokenPost(ctx, session, endpoints.Token, form, tokenEntry.Scopes, self.settings, self.clock)
	if err != nil {
		again, err := self.refreshRefused(ctx, store, entry, definition, opened.Entry, err)
		return nil, again, err
	}
	defer answer.clear()
	generation := opened.Entry.Generation
	if 0 < len(answer.refreshToken) {
		result, err := store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId:       entry.RepoId,
			ClientId:     tokenEntry.ClientId,
			Generation:   opened.Entry.Generation,
			Source:       ConnectionTokenRefreshed,
			RefreshToken: answer.refreshToken,
		})
		if err != nil {
			return nil, false, err
		}
		if result.Outcome == ConnectionTokenWritten {
			generation += 1
		}
	}
	held := self.hold(connectionHeldKey{repoId: entry.RepoId, clientId: tokenEntry.ClientId}, answer.accessToken, answer.expiresIn)
	return &ConnectionAccess{RepoId: entry.RepoId, Connection: entry.Connection, Definition: definition, ClientId: tokenEntry.ClientId,
		ExpiresAt: held.expiresAt, Fresh: true, generation: generation, accessToken: held.accessToken}, false, nil
}

// The definition's client of clientId, nil for none.
func connectionClientById(definition *ServiceDefinition, clientId string) *ServiceDefinitionClient {
	for _, client := range definition.Clients {
		if client.ClientId == clientId {
			return client
		}
	}
	return nil
}
