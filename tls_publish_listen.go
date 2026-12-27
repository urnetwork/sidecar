//go:build !ios_extension && !sidecar_http

// A publish that a program inside this app serves itself (§13.10, §13.17; DESIGN-COMPUTE.md §58.7): `PublishTls` in the
// first two of its steps, the name's checks and its grant past the gate, for an audience and a time; then, in place of
// a front to a local port, the app listener's own (ListenTls), whose registration the publish's grant covers. No port
// of the device opens, so no other program on it can reach what the visitors reach.
//
// The name is held as a publish's is, so nothing else here takes it, and it is among the device's publishes, with its
// audience and end. Closing it ends the registration at once and leaves the grant, under which the same program serves
// the name again without asking, until the grant ends; UnpublishTls and EndTlsPublishGrant end that too, and so does the
// name published for anything else (tls_publish_unopened.go).

package sidecar

import (
	"cmp"
	"context"
	"crypto/rand"
)

// One such name. Closed once, by whoever is first.
type TlsPublishedListener struct {
	*TlsListener
	publisher *tlsPublisher
	name      string
}

// Takes the name back at once and ends its visitors' connections.
func (self *TlsPublishedListener) Close() error {
	self.publisher.release(self.name, self.TlsListener)
	return self.TlsListener.Close()
}

// Publishes a name that this process serves. *ApprovalPendingError while its request waits for a person: the same call
// made again after the decision carries on. granted runs once the grant stands and before the name opens, and an error
// of it opens nothing; nil for none. settings' Target is empty.
func (self *Sidecar) PublishTlsListen(ctx context.Context, settings *TlsPublishSettings, granted func() error) (*TlsPublishedListener, *TlsPublishResult, error) {
	if sidecarEnrolledPageLeg {
		return nil, nil, ErrTlsComponentAbsent
	}
	publisher, err := self.tlsPublisher()
	if err != nil {
		return nil, nil, err
	}
	return publisher.publishListen(ctx, settings, granted, func(ctx context.Context, name string) (*TlsListener, error) {
		return self.ListenTls(ctx, name, &TlsListenSettings{})
	})
}

// Publishes a name that this process serves itself and returns the listener for it.
func (self *tlsPublisher) publishListen(ctx context.Context, settings *TlsPublishSettings, granted func() error,
	listen func(ctx context.Context, name string) (*TlsListener, error)) (*TlsPublishedListener, *TlsPublishResult, error) {
	if settings == nil {
		return nil, nil, ErrTlsPublishInvalid
	}
	copied := *settings
	copied.inProcess = true
	plan, serverNames, err := self.plan(ctx, &copied)
	if err != nil {
		return nil, nil, err
	}
	over, reserved := self.reserve(plan.name)
	if !reserved {
		return nil, nil, ErrTlsPublishPublished
	}
	before := over
	var publish *tlsPublish
	defer func() {
		self.settle(plan.name, cmp.Or(publish, over))
		self.opened(plan.name, publish, before)
	}()
	if err := self.starting(ctx, plan.name, plan.actionKey(&copied)); err != nil {
		return nil, nil, err
	}
	result, err := self.grant(ctx, plan, serverNames, &copied, &over)
	if err != nil {
		return nil, nil, err
	}
	if granted != nil {
		if err := granted(); err != nil {
			return nil, nil, err
		}
	}
	generation := make([]byte, canonicalActionPublishGenerationByteCount)
	if _, err := rand.Read(generation); err != nil {
		return nil, nil, err
	}
	listener, err := listen(ctx, plan.name)
	if err != nil {
		return nil, nil, err
	}
	result.Serving = true
	publish = &tlsPublish{result: result, endpoint: listener, key: plan.actionKey(&copied), host: plan.host, port: plan.port, alpn: plan.alpn,
		generation: generation}
	answer := *result
	return &TlsPublishedListener{TlsListener: listener, publisher: self, name: plan.name}, &answer, nil
}

// Gives a name back, where endpoint is still what holds it. Its grant stays for the same program alone.
func (self *tlsPublisher) release(name string, endpoint tlsPublishEndpoint) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if publish := self.publishes[name]; publish != nil && publish.endpoint == endpoint {
		delete(self.publishes, name)
		self.rememberWithLock(name, tlsPublishUnopened{key: publish.key, grantId: publish.result.GrantId})
	}
}

// Ends the grant that a publish of this device's activated, as its subject's own filing, whether the name is served now
// or not.
func (self *Sidecar) EndTlsPublishGrant(ctx context.Context, grantId []byte) error {
	if sidecarEnrolledPageLeg {
		return ErrTlsComponentAbsent
	}
	publisher, err := self.tlsPublisher()
	if err != nil {
		return err
	}
	return publisher.backend.revokeGrant(ctx, grantId, SidecarActUnconfirmed)
}
