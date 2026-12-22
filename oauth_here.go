//go:build !ios_extension && !sidecar_http

// Use on this device (DESIGN-COMPUTE §25.7's Per platform row, §25.5's Android row; Q-CONN-13; CONN-M13-06): a
// connection another platform made, made usable here.
//
//	desktop, iPhone  the person's act, in the Connected services screen or ur connect <label> --here on /dev/tty: §25.5's
//	                 flow with login_hint set to the record's account (ConnectPurposeUseHere, oauth_flow.go), its token
//	                 written as this platform's entry only once the new ID token's iss and sub equal the record's, else
//	                 account_mismatch with nothing written. A connection its provider rejected is connected again by the
//	                 same act and the same checks (ConnectPurposeReconnect), whatever token of it stands here
//	Android, Google  no flow: AuthorizationClient, through the host, asked for the record's account and the features'
//	                 scopes at the connection's first use, taking a token without the person where Google grants one;
//	                 where Google would show its consent, or the phone holds no such account, the person's act is
//	                 needed (UseHere, which shows the consent, or offers to add the account in Android's settings). At
//	                 each app process's first token the account's sub is read from the userinfo endpoint, and a token for
//	                 another account is refused as account_mismatch, dropped unused; Android keeps no token, so nothing
//	                 is written
//
// Until a connection is usable here, its tools raise a ui_request of kind connect naming it in a run the person is
// attached to, and answer connect_on_device to any other caller (ConnectionClient.askHere). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// What UseHere is asked.
type ConnectionUseHereArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	RepoId Id
}

// What UseHere began or did.
type ConnectionUseHere struct {
	// A desktop's or an iPhone's sign-in, which the caller opens and waits on or completes as any (oauth_flow.go), and
	// closes; nil on Android.
	Flow *ConnectFlow
	// Android: AuthorizationClient answered for the record's account, so the connection is usable on this phone now.
	Usable bool
}

// Makes repoId's connection usable on this device, the person's act (see the file header).
func (self *ConnectionClient) UseHere(ctx context.Context, args *ConnectionUseHereArgs) (*ConnectionUseHere, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	store, err := self.connector.store()
	if err != nil {
		return nil, err
	}
	me, memberId, err := self.connector.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if err := store.ownRepo(args.RepoId, memberId); err != nil {
		return nil, err
	}
	entry, err := store.Read(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	definition, err := store.Definition(entry.Connection)
	if err != nil {
		return nil, err
	}
	android := definition.Client(ServicePlatformAndroid)
	if me.Platform != DeviceSealPlatformAndroid || android == nil || android.Redirect.Kind != ServiceRedirectAndroidAuthorization {
		flow, err := self.connector.Begin(ctx, &ConnectArgs{Origin: args.Origin, Purpose: ConnectPurposeUseHere, RepoId: args.RepoId})
		if err != nil {
			return nil, err
		}
		return &ConnectionUseHere{Flow: flow}, nil
	}
	if err := connectionUsable(entry.Connection); err != nil {
		return nil, err
	}
	// no refresh slot: an Android phone keeps no refresh token to serialize, and a tool's call that holds the slot may
	// be waiting on this very act (askHere)
	access, err := self.androidToken(ctx, &ConnectionTokenArgs{RepoId: args.RepoId}, entry, definition, android, true, true)
	if err != nil {
		return nil, err
	}
	access.Clear()
	return &ConnectionUseHere{Usable: true}, nil
}

// An Android phone's token of a Google connection (see the file header): one held while it is good, else
// AuthorizationClient's, the account's sub read from userinfo at this process's first token. interactive is the
// person's act (UseHere), which may show Google's consent; a tool's call is not, and where Google would show it, or the
// phone holds no such account, it asks the person in a run they are attached to, else answers connect_on_device.
func (self *ConnectionClient) androidToken(ctx context.Context, args *ConnectionTokenArgs, entry *ConnectionEntry, definition *ServiceDefinition, client *ServiceDefinitionClient, forceRefresh bool, interactive bool) (*ConnectionAccess, error) {
	connection := entry.Connection
	key := connectionHeldKey{repoId: entry.RepoId, clientId: client.ClientId}
	if forceRefresh {
		self.dropKey(key)
	} else if held := self.heldToken(key); held != nil {
		return &ConnectionAccess{RepoId: entry.RepoId, Connection: connection, Definition: definition, ClientId: client.ClientId,
			ExpiresAt: held.expiresAt, accessToken: held.accessToken}, nil
	}
	authorizer := self.connector.authorizer()
	if authorizer == nil {
		return nil, fmt.Errorf("%w: %s", connectionOnDeviceRefusal(), connectAuthorizerUnsetMessage)
	}
	features := definition.Narrow(connection.ApiHosts, connection.FeatureNames()).Features
	scopes, err := definition.Scopes(features)
	if err != nil {
		return nil, err
	}
	request := &ConnectAuthorizeRequest{Service: definition.Id, ClientId: client.ClientId, Scopes: scopes, Interactive: interactive}
	if connection.Account != nil {
		request.Account = connection.Account.Name
	}
	authorization, err := authorizer.Authorize(ctx, request)
	if !interactive && (errors.Is(err, ErrConnectConsentRequired) || errors.Is(err, ErrConnectAccountMissing) || errors.Is(err, ErrConnectDeclined)) {
		// the person's act is needed: asked where they are attached, which makes the connection usable here (UseHere,
		// the act that shows Google's consent), and then AuthorizationClient asked again, still without the person
		if askErr := self.askHere(ctx, args, connection); askErr != nil {
			return nil, askErr
		}
		authorization, err = authorizer.Authorize(ctx, request)
		if errors.Is(err, ErrConnectConsentRequired) || errors.Is(err, ErrConnectAccountMissing) || errors.Is(err, ErrConnectDeclined) {
			return nil, connectionOnDeviceRefusal()
		}
	}
	if err != nil {
		return nil, err
	}
	defer clear(authorization.AccessToken)
	if len(authorization.AccessToken) == 0 {
		return nil, connectionOnDeviceRefusal()
	}
	testHookSecret(connectAccessTokenSecretKind, authorization.AccessToken)
	checked := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.androidChecked[entry.RepoId]
	}()
	if !checked {
		store, err := self.connector.store()
		if err != nil {
			return nil, err
		}
		session, err := self.Session(store, entry, definition, definition.Hosts)
		if err != nil {
			return nil, err
		}
		endpoints, err := self.endpoints(ctx, session, entry, definition)
		if err != nil {
			session.Close()
			return nil, err
		}
		userinfo, err := connectUserinfoGet(ctx, session, endpoints.Userinfo, authorization.AccessToken, self.settings, self.clock)
		session.Close()
		if err != nil {
			return nil, err
		}
		if userinfo.Sub != connection.Subject {
			// another Google account's token: dropped unused
			return nil, serviceRefusal(ServiceCodeAccountMismatch, nil, "AuthorizationClient answered for another account than the connection's")
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.androidChecked[entry.RepoId] = true
		}()
	}
	if 0 < len(authorization.Scopes) && !slices.ContainsFunc(features, func(feature string) bool { return definition.FeatureOn(feature, authorization.Scopes) }) {
		return nil, serviceRefusal(ServiceCodeFeatureMissing, nil, "AuthorizationClient granted none of the connection's features on this phone")
	}
	held := self.hold(key, authorization.AccessToken, authorization.ExpiresIn)
	return &ConnectionAccess{RepoId: entry.RepoId, Connection: connection, Definition: definition, ClientId: client.ClientId,
		ExpiresAt: held.expiresAt, Fresh: true, accessToken: held.accessToken}, nil
}
