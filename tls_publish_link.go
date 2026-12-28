//go:build !sidecar_http && !ios_extension

// The link of a publication for whoever has it, --audience link on http (DESIGN.md, 13.10; tls_link.go has its check).
//
//	is     32 random bytes, no signed token: a token is some 4,700 characters long, more than most chats send. Only the
//	       publication's front knows it, by its hash; the publisher keeps the link in memory for the person to copy
//	made   once the endpoint stands, under the grant that the front enforces, until that grant's end or, under one with
//	       no end, for PublishLinkCertificateLifetime. The person's yes was to this audience, so a link needs no other
//	one    a publication has one at a time. The person may ask for a new one, which ends the one before: its cookies and
//	       the connections that came by it. A change of who may open the name ends it too, and makes one where the new
//	       choice is the link
//	end    with the publication, whose front alone knows which one counts
//	start  a publication that comes back after a start of ur or the app (tls_names_back.go) opens by the same link, since
//	       the person gave it away. So it is kept with that publication's row, in the component's sealed store, where the
//	       certificates' keys are, until the publication ends or has another link or audience
//
// The link is a secret: whoever holds it gets in. It is on no log and in no error, and it isn't in TlsPublishResult, which
// tls.status and an agent's tool answer from. Only a person's own calls answer it: tls.publish, tls.names and what else
// answers one of the names. A visitor's TLS ends on this device, so neither the
// edge nor a certificate sees it, and the front keeps it from the service behind it and from any referrer.

package sidecar

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The publication has no link: its audience is another one, or it is raw and has a client certificate instead.
var ErrTlsPublishNoLink = errors.New("tls publish: no link opens it")

// An endpoint that makes the publication's link. One that doesn't is asked for none.
type tlsPublishLinkMaker interface {
	// A link at address, the publication's own, which from then on is the one that counts: a new one, or with before, the
	// link from before a start, one that opens by the same secret. longest is its life under a grant with no end. On an
	// error the one that there was still counts.
	makeLink(address string, longest time.Duration, before string) (string, error)
	// Ends the link there is.
	endLink()
}

// Whether the publication's visitors come by a link that it makes.
func (self *TlsPublishResult) opensByLink() bool {
	return self.Audience == TlsPublishAudienceLink && self.AppMode == TlsPublishAppModeHttp
}

// Makes name's link anew. ErrTlsPublishAbsent when this device publishes no such name, ErrTlsPublishNoLink where none
// opens it.
func (self *tlsPublisher) newLink(name string) (string, error) {
	self.linkLock.Lock()
	defer self.linkLock.Unlock()
	if self.keeper == nil {
		return self.newLinkWithLock(name)
	}
	// the one before is taken out first: one that a person replaced never opens anything after a start
	if err := self.keeper.publishLinkEnding(name); err != nil {
		return "", err
	}
	defer self.keeper.publishChanged(name)
	return self.newLinkWithLock(name)
}

// See newLink. The caller holds linkLock, so that one link of a name is made at a time.
func (self *tlsPublisher) newLinkWithLock(name string) (string, error) {
	publish := self.lives()[name]
	if publish == nil {
		return "", ErrTlsPublishAbsent
	}
	maker, ok := publish.endpoint.(tlsPublishLinkMaker)
	if !ok || !publish.result.opensByLink() {
		return "", ErrTlsPublishNoLink
	}
	link, err := maker.makeLink(publish.result.Url, self.settings.PublishLinkCertificateLifetime, "")
	if err != nil {
		return "", err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	live := self.publishes[name]
	if live == nil || live.endpoint != publish.endpoint {
		// ended meanwhile, and the link with it
		return "", ErrTlsPublishAbsent
	}
	live.link = link
	return link, nil
}

// Ends name's link once who may open the name was changed, and makes one where the new choice is the link. Without one
// nobody gets in, and the person can ask for it.
func (self *tlsPublisher) relink(name string) {
	self.linkLock.Lock()
	defer self.linkLock.Unlock()
	maker := func() tlsPublishLinkMaker {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publish := self.publishes[name]
		if publish == nil || publish.link == "" && !publish.result.opensByLink() {
			return nil
		}
		publish.link = ""
		maker, _ := publish.endpoint.(tlsPublishLinkMaker)
		return maker
	}()
	if maker == nil {
		return
	}
	maker.endLink()
	self.newLinkWithLock(name)
}

// The link of name, empty for none.
func (self *tlsPublisher) linkOf(name string) string {
	if publish := self.lives()[name]; publish != nil {
		return publish.link
	}
	return ""
}

var _ tlsPublishLinkMaker = (*sidecarTlsPublishEndpoint)(nil)

// See tlsPublishLinkMaker.
func (self *sidecarTlsPublishEndpoint) makeLink(address string, longest time.Duration, before string) (string, error) {
	front, target := self.front, self.front.target
	now := front.clock.Now()
	grant := front.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	if grant == nil || grant.Audience != protocol.AclAudience_ACL_AUDIENCE_LINK {
		return "", fmt.Errorf("%w: the grant in force is no link's", ErrTlsPublishUnavailable)
	}
	// of several rules that grant the publish, the one that ends last
	var grantId []byte
	var until time.Time
	for _, held := range grant.GrantIds {
		// as the front checks it at each request (linkUntil)
		own := front.policy.PublishGrantOf(front.sidecarId, held, target.Name, target.host(), now)
		if own == nil || own.Audience != protocol.AclAudience_ACL_AUDIENCE_LINK {
			continue
		}
		end := own.Expires
		if end.IsZero() {
			end = now.Add(longest)
		}
		if grantId == nil || until.Before(end) {
			grantId, until = held, end
		}
	}
	if grantId == nil {
		return "", fmt.Errorf("%w: no grant of this device's own", ErrTlsPublishUnavailable)
	}
	secret, link, err := newTlsFrontLink(grantId, target.ServerNames[0], until)
	if err != nil {
		return "", err
	}
	if before != "" {
		if secret, err = tlsLinkUrlSecret(before); err != nil {
			return "", err
		}
		link = tlsFrontLinkOf(secret, grantId, target.ServerNames[0], until)
	}
	front.setLink(link)
	return tlsLinkUrlAt(address, secret), nil
}

// See tlsPublishLinkMaker.
func (self *sidecarTlsPublishEndpoint) endLink() {
	self.front.setLink(nil)
}

// The secret in link, one that makeLink answered.
func tlsLinkUrlSecret(link string) ([]byte, error) {
	_, value, _ := strings.Cut(link, tlsLinkPath+"?"+tlsLinkQueryParameter+"=")
	secret, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(secret) != tlsLinkSecretByteCount {
		// the text says nothing of it
		return nil, ErrTlsLinkToken
	}
	return secret, nil
}
