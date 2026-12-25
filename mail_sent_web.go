//go:build !ios_extension && !sidecar_http

// The pictures of a message that are on the web, once the person asks for them (DESIGN-UI.md B12, Q-UI-21; D-FETCH-2,
// IC-7, I-13). Until then nothing looks up a name or connects.
//
//	asked     LoadSentPictures begins one load of one message, and ReadLoadedPicture gives its pictures by their numbers.
//	          Neither remembers that it was asked, and neither is behind an agent's call: a program names no picture
//	address   read from the message here, so no app and no paired device can name one
//	way       the network's exit (MailClient.picturesEgress; fetch_egress.go), one for the whole load: a sender's server
//	          sees the exit's address. Where there is none, and on an enclave whose way out is direct,
//	          ErrMailSentPicturesOff: nothing leaves by a direct connection. For a paired device the receiver asks, by
//	          its exit
//	hosts     looked up by the exit, and every address checked before the request and again after each redirect: this
//	          device's own, a private network's and the network's are refused
//	https     alone. An http address is asked by https, as browsers ask for a picture on a secure page, so whoever
//	          carries the request can't read which message it is of
//	tells     the address itself, which can say to its sender that this message was opened, and when. No cookie, no
//	          referrer, no language and no name of this app go with it
//	bounds    MailSentWebSettings': a few at once, a few redirects, a time for each and for them all, and the bytes of them
//	          all. A load ends once each picture was answered, at its time, once nobody asks for the next one, or as the
//	          client's mailbox changes
//	bytes     a stranger's: each is written anew as one inside a message is (mail_sent_picture.go), and kept nowhere here
//
// Nothing here logs an address or a host, and no error names one. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// What Apple's Mail sends for a picture too: it tells a sender's server nothing of this app or device.
	mailSentWebUserAgent = "Mozilla/5.0"
	// What mail_sent_picture.go reads.
	mailSentWebAccept = "image/png,image/jpeg,image/gif,image/webp"
	// The most bytes of a redirect's own page read past, so its connection serves the next picture.
	mailSentWebDrainByteCount = 4 * 1024
)

// A picture did not come, and may if it is asked for again.
var errMailSentPictureUnread = errors.New("mail: a picture from the web did not come")

// One load of a message's pictures from the web.
type mailSentLoad struct {
	// what LoadSentPictures answered, and the message it is of
	id  Id
	ref MailMessageRef
	// over as the load is
	ctx       context.Context
	cancel    context.CancelFunc
	settings  *MailSentWebSettings
	transport *http.Transport
	// a place for each picture asked for at once
	places chan struct{}
	// the longest address, and the most bytes of one picture
	addressMaxByteCount int
	pictureMaxByteCount int
	// the bytes it may still take
	left atomic.Int64

	stateLock sync.Mutex
	// the pictures nobody has yet, by number, and how many have no answer yet
	addresses map[int]string
	pending   int
	// the pictures asked for now; with none, idle ends the load
	readCount int
	clock     Clock
	stopIdle  func() bool
}

// Begins to load the message's pictures from the web, which the person asked for, and answers what ReadLoadedPicture
// takes. ErrMailSentPicturesOff where this device can't.
func (self *MailClient) LoadSentPictures(ctx context.Context, ref MailMessageRef) (Id, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return Id{}, err
		}
		return remote.loadSentPictures(ctx, ref)
	}
	message, err := func() (*MailSentMessage, error) {
		if err := self.takeSentTurn(ctx); err != nil {
			return nil, err
		}
		defer self.endSentTurn()
		message, _, err := self.readSentLocal(ctx, ref)
		return message, err
	}()
	if err != nil {
		return Id{}, err
	}
	addresses := map[int]string{}
	for i, picture := range message.Pictures {
		if picture.address != "" {
			addresses[i+1] = picture.address
		}
	}
	if len(addresses) == 0 {
		return Id{}, errMailSentPictureAbsent
	}
	fetcher, open, err := self.picturesEgress()
	if err != nil {
		return Id{}, ErrMailSentPicturesOff
	}
	session, err := open(ctx)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return Id{}, ctx.Err()
		case SidecarEgressCodeOf(err) == SidecarEgressCodeUnavailable:
			return Id{}, ErrMailSentPicturesOff
		}
		return Id{}, errMailSentPictureUnread
	}
	settings := self.sentSettings()
	load := &mailSentLoad{
		id: NewId(), ref: ref, settings: settings.Web, addresses: addresses, pending: len(addresses), clock: self.clock,
		places:              make(chan struct{}, settings.Web.AtOnceMaxCount),
		addressMaxByteCount: fetcher.settings.FetchUrlMaxByteCount, pictureMaxByteCount: settings.Picture.MaxByteCount,
	}
	load.left.Store(settings.Web.MaxByteCount)
	load.transport = fetcher.mailSentTransport(session, settings.Web)
	// it outlasts the call that begins it
	load.ctx, load.cancel = context.WithTimeout(context.WithoutCancel(ctx), settings.Web.Duration)
	context.AfterFunc(load.ctx, func() {
		load.transport.CloseIdleConnections()
		session.Close()
	})
	load.stopIdle = self.clock.AfterFunc(settings.Web.IdleTimeout, load.endIdle)
	self.keepSentLoad(load)
	return load.id, nil
}

// Keeps load beside the others that still run, the oldest of too many ended.
func (self *MailClient) keepSentLoad(load *mailSentLoad) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		load.end()
		return
	}
	loads := []mailSentLoading{}
	for _, kept := range self.sentLoads {
		if kept.(*mailSentLoad).ctx.Err() == nil {
			loads = append(loads, kept)
		}
	}
	for load.settings.LoadMaxCount <= len(loads) {
		loads[0].end()
		loads = loads[1:]
	}
	self.sentLoads = append(loads, load)
}

// The load of ref's pictures by its id, nil once it is over.
func (self *MailClient) sentLoad(id Id, ref MailMessageRef) *mailSentLoad {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, kept := range self.sentLoads {
		if load := kept.(*mailSentLoad); load.id == id && load.ref == ref && load.ctx.Err() == nil {
			return load
		}
	}
	return nil
}

// One picture of a load, written anew by this device: number as MailSentMessage.Pictures counts it, from 1. An
// ErrMailSentPicture for one this device never shows, and each picture once. Any other error is of this time alone, and
// a load that still runs gives the picture when it is asked again.
func (self *MailClient) ReadLoadedPicture(ctx context.Context, ref MailMessageRef, loadId Id, number int) (*MailSentImage, error) {
	if number <= 0 {
		return nil, errMailSentPictureAbsent
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.readLoadedPicture(ctx, ref, loadId, number)
	}
	load := self.sentLoad(loadId, ref)
	if load == nil {
		return nil, errMailSentPictureUnread
	}
	entry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	if err != nil {
		if errors.Is(err, ErrMailViewEntryAbsent) {
			// nothing more is asked of an erased message's sender
			load.end()
		}
		return nil, err
	}
	image, err := load.read(ctx, number, func(ctx context.Context, data []byte) (*MailSentImage, error) {
		if err := self.takeSentTurn(ctx); err != nil {
			return nil, err
		}
		defer self.endSentTurn()
		return mailSentImageOf(ctx, data, self.sentSettings().Picture)
	})
	if err != nil {
		return nil, err
	}
	image.Trust = MailTrustMember
	if MailEntryUntrusted(entry.Entry) {
		image.Trust = MailTrustUntrusted
	}
	return image, nil
}

// See mailSentLoading.
func (self *mailSentLoad) end() {
	self.cancel()
}

// Ends a load that nobody asks a picture of.
func (self *mailSentLoad) endIdle() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.readCount == 0 {
		self.end()
	}
}

// Notes that a picture is asked for, and gives what notes its end.
func (self *mailSentLoad) enter() func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readCount += 1
	self.stopIdle()
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.readCount -= 1
		if self.readCount == 0 && self.ctx.Err() == nil {
			self.stopIdle = self.clock.AfterFunc(self.settings.IdleTimeout, self.endIdle)
		}
	}
}

// The picture of that number as copyOf writes it.
func (self *mailSentLoad) read(ctx context.Context, number int, copyOf func(ctx context.Context, data []byte) (*MailSentImage, error)) (*MailSentImage, error) {
	defer self.enter()()
	address, ok := self.take(number)
	if !ok {
		return nil, errMailSentPictureAbsent
	}
	image, err := func() (*MailSentImage, error) {
		// the caller's end, the load's, and the picture's own time
		readCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(self.ctx, cancel)()
		select {
		case self.places <- struct{}{}:
			defer func() { <-self.places }()
		case <-readCtx.Done():
			return nil, readCtx.Err()
		}
		data, err := self.fetch(readCtx, address)
		if err != nil {
			return nil, err
		}
		return copyOf(readCtx, data)
	}()
	if err == nil || errors.Is(err, ErrMailSentPicture) {
		self.answered()
		return image, err
	}
	self.giveBack(number, address)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// what failed may name the host
	return nil, errMailSentPictureUnread
}

// Removes and gives the address of a numbered picture, so that one caller fetches it.
func (self *mailSentLoad) take(number int) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	address, ok := self.addresses[number]
	delete(self.addresses, number)
	return address, ok
}

// Puts a picture's address back to be taken again.
func (self *mailSentLoad) giveBack(number int, address string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addresses[number] = address
}

// Counts a picture's answer, the last of which ends the load.
func (self *mailSentLoad) answered() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pending -= 1
	if self.pending == 0 {
		self.end()
	}
}

// The bytes at address, its redirects followed.
func (self *mailSentLoad) fetch(ctx context.Context, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.Timeout)
	defer cancel()
	for redirectCount := 0; ; redirectCount += 1 {
		target, ok := mailSentWebTarget(address, self.addressMaxByteCount)
		if !ok {
			return nil, ErrMailSentPicture
		}
		data, location, err := self.ask(ctx, target)
		if err != nil || location == "" {
			return data, err
		}
		next, err := target.Parse(location)
		if err != nil || self.settings.RedirectMaxCount <= redirectCount {
			return nil, ErrMailSentPicture
		}
		address = next.String()
	}
}

// One GET of target: its bytes, or where it redirects to.
func (self *mailSentLoad) ask(ctx context.Context, target *url.URL) (data []byte, location string, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, "", ErrMailSentPicture
	}
	// these alone (the file header's tells row)
	request.Header = http.Header{"User-Agent": {mailSentWebUserAgent}, "Accept": {mailSentWebAccept}}
	// a RoundTrip follows no redirect and keeps no cookie
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		if ctx.Err() == nil {
			switch SidecarEgressCodeOf(err) {
			case SidecarEgressCodeAddressRefused, SidecarEgressCodeNameRefused, SidecarEgressCodePortRefused, SidecarEgressCodeNoSuchHost:
				return nil, "", ErrMailSentPicture
			}
		}
		return nil, "", err
	}
	defer response.Body.Close()
	status := response.StatusCode
	if location, redirect := fetchRedirectLocation(&fetchHopResponse{status: status, header: response.Header}); redirect {
		io.CopyN(io.Discard, response.Body, mailSentWebDrainByteCount)
		return nil, location, nil
	}
	switch {
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, http.StatusInternalServerError <= status:
		return nil, "", errMailSentPictureUnread
	case status != http.StatusOK, int64(self.pictureMaxByteCount) < response.ContentLength, self.left.Load() <= 0:
		return nil, "", ErrMailSentPicture
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, int64(self.pictureMaxByteCount)+1))
	if self.left.Add(-int64(len(data))) < 0 || self.pictureMaxByteCount < len(data) {
		return nil, "", ErrMailSentPicture
	}
	return data, "", err
}

// The https address a picture is asked by, false for one that is asked for by none.
func mailSentWebTarget(address string, maxByteCount int) (*url.URL, bool) {
	opened, _, ok := mailSentWebAddress(address, maxByteCount)
	if !ok {
		return nil, false
	}
	target, err := url.Parse(opened)
	if err != nil {
		return nil, false
	}
	if target.Scheme == "http" {
		if port := target.Port(); port != "" && port != "80" {
			return nil, false
		}
		target.Scheme, target.Host = "https", target.Hostname()
	}
	target.Fragment, target.RawFragment = "", ""
	return target, true
}

// The connections of one load, each through session to addresses checked for it, and kept for the load's next pictures
// from the same host.
func (self *FetchClient) mailSentTransport(session FetchSession, settings *MailSentWebSettings) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			if err != nil {
				return nil, err
			}
			if EgressPrivateName(host, []string{"localhost"}) {
				return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "a name of this device's own")
			}
			addrs, err := session.Resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			// the session checks these and the network's own; here too, whatever the session is
			if addrs, err = (&EgressAddressCheck{}).CheckAll(addrs); err != nil {
				return nil, err
			}
			return session.DialPinned(ctx, host, uint16(port), addrs)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    self.rootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// no client certificate, whatever the site asks
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			},
		},
		TLSHandshakeTimeout:    settings.Timeout,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost:    settings.AtOnceMaxCount,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(self.settings.FetchHeaderMaxByteCount),
	}
}

// Begins a load on the receiver, which asks for the pictures by its own way out.
func (self *mailRemoteCall) loadSentPictures(ctx context.Context, ref MailMessageRef) (Id, error) {
	request, err := mailRemoteJson(&mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id})
	if err != nil {
		return Id{}, err
	}
	reply, err := self.send(ctx, MailRemoteCallLoadPictures, request)
	if err != nil {
		return Id{}, err
	}
	load := &mailRemoteLoadReply{}
	if err := mailRemoteReplyInto(reply, load); err != nil {
		return Id{}, err
	}
	return load.Load, nil
}

// One picture of the receiver's load. It is not kept here: the person asked for it on this visit alone.
func (self *mailRemoteCall) readLoadedPicture(ctx context.Context, ref MailMessageRef, loadId Id, number int) (*MailSentImage, error) {
	request, err := mailRemoteJson(&mailRemoteLoadedPictureRequest{
		mailRemoteSentPictureRequest: mailRemoteSentPictureRequest{
			mailRemoteMessageRequest: mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id}, Picture: number,
		}, Load: loadId,
	})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallReadLoadedPicture, request)
	if err != nil {
		return nil, err
	}
	return mailSentRemoteImage(reply, self.client.sentSettings().Picture)
}
