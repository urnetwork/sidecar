// Package compat compares curl of ur bash with the real one (CO-291). Its cases are in curl/testdata/compat, in the form of
// package bash/compat. tools/curlcompat runs them with real curl 8 in a Debian container without a network, against the
// Server here, and records what came out. The tests then run them in ours against the same Server and hold the two together.
// So nothing here asks a site, and no answer has a date or a number that is another one tomorrow.
package compat

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// The names that the cases ask, all at this computer. Others aren't found.
var Hosts = []string{"site.example", "www.site.example", "other.example", "wrong.example", "expired.example", "stranger.example"}

// A small HTTP server whose answers are written by hand, so that they can be wrong.
type Server struct {
	// Calls it when it keeps a client waiting for good, with the client's own address and how many bytes that had until
	// then. Nil for nobody.
	OnHang func(client string, byteCount int)
	// Who signed the certificates of its names.
	Authority []byte

	secure *tls.Config

	stateLock  sync.Mutex
	pathCounts map[string]int
}

// A server whose certificates are good at a time.
func NewServer(now time.Time) (*Server, error) {
	authorityKey, authority, err := signed("The cases' own authority", now.Add(-24*time.Hour), now.Add(24*time.Hour), nil, nil)
	if err != nil {
		return nil, err
	}
	strangerKey, stranger, err := signed("Nobody's authority", now.Add(-24*time.Hour), now.Add(24*time.Hour), nil, nil)
	if err != nil {
		return nil, err
	}
	hostCertificates := map[string]*tls.Certificate{}
	for _, host := range Hosts {
		name, from, to, parentKey, parent := host, now.Add(-time.Hour), now.Add(time.Hour), authorityKey, authority
		switch host {
		case "wrong.example":
			name = "another.example"
		case "expired.example":
			from, to = now.Add(-3*time.Hour), now.Add(-2*time.Hour)
		case "stranger.example":
			parentKey, parent = strangerKey, stranger
		}
		key, made, err := signed(name, from, to, parentKey, parent)
		if err != nil {
			return nil, err
		}
		hostCertificates[host] = &tls.Certificate{Certificate: [][]byte{made.Raw}, PrivateKey: key}
	}
	return &Server{
		Authority: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Raw}),
		secure: &tls.Config{NextProtos: []string{"http/1.1"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if found := hostCertificates[hello.ServerName]; found != nil {
				return found, nil
			}
			return hostCertificates["site.example"], nil
		}},
		pathCounts: map[string]int{},
	}, nil
}

// A certificate of a name, signed by a parent, or by itself as an authority.
func signed(name string, from time.Time, to time.Time, parentKey *ecdsa.PrivateKey, parent *x509.Certificate) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	number, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}
	made := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: to, KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if parent == nil {
		made.IsCA, made.KeyUsage = true, x509.KeyUsageCertSign
		parentKey, parent = key, made
	} else {
		made.DNSNames, made.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	encoded, err := x509.CreateCertificate(rand.Reader, made, parent, key.Public(), parentKey)
	if err != nil {
		return nil, nil, err
	}
	read, err := x509.ParseCertificate(encoded)
	return key, read, err
}

// Forgets what the case before did.
func (self *Server) Reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.pathCounts)
}

// Answers a listener's connections until it is closed.
func (self *Server) Serve(listener net.Listener, isSecure bool) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if isSecure {
				conn = tls.Server(conn, self.secure)
			}
			reader := bufio.NewReader(conn)
			for self.answer(conn, reader) {
			}
			if closer, ok := conn.(interface{ CloseWrite() error }); ok {
				// what the client still sends is taken, so that its connection ends and isn't reset
				_ = closer.CloseWrite()
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = io.Copy(io.Discard, conn)
			}
		}()
	}
}

type request struct {
	conn    net.Conn
	reader  *bufio.Reader
	method  string
	path    string
	query   url.Values
	version string
	head    string
	headers map[string]string
	body    []byte
}

// Reads a query whose values may have a ; as it is.
func readQuery(text string) url.Values {
	values := url.Values{}
	for field := range strings.SplitSeq(text, "&") {
		name, value, _ := strings.Cut(field, "=")
		if plain, err := url.QueryUnescape(value); err == nil {
			value = plain
		}
		values.Add(name, value)
	}
	return values
}

func readRequest(conn net.Conn, reader *bufio.Reader) (*request, error) {
	asked := &request{conn: conn, reader: reader, headers: map[string]string{}}
	if first, err := reader.Peek(1); err != nil || first[0] < 'A' || 'Z' < first[0] {
		// TLS where none is spoken
		return nil, errors.New("no request")
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		asked.head += line
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if asked.method == "" {
			words := strings.Fields(line)
			if len(words) != 3 {
				return nil, fmt.Errorf("a first line of %d words", len(words))
			}
			target := words[1]
			if _, rest, ok := strings.Cut(target, "://"); ok && target[0] != '/' {
				_, target, _ = strings.Cut(rest, "/")
				target = "/" + target
			}
			path, query, _ := strings.Cut(target, "?")
			asked.method, asked.path, asked.version = words[0], path, words[2]
			asked.query = readQuery(query)
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		asked.headers[strings.ToLower(name)] = strings.TrimSpace(value)
	}
	if strings.EqualFold(asked.headers["expect"], "100-continue") {
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return nil, err
		}
	}
	if strings.Contains(asked.headers["transfer-encoding"], "chunked") {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return nil, err
			}
			size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
			if err != nil {
				return nil, err
			}
			chunk := make([]byte, size+2)
			if _, err := io.ReadFull(reader, chunk); err != nil {
				return nil, err
			}
			asked.body = append(asked.body, chunk[:size]...)
			if size == 0 {
				return asked, nil
			}
		}
	}
	size, _ := strconv.Atoi(asked.headers["content-length"])
	asked.body = make([]byte, size)
	_, err := io.ReadFull(reader, asked.body)
	return asked, err
}

// Reads a request and answers it. isMore says that the connection takes another.
func (self *Server) answer(conn net.Conn, reader *bufio.Reader) (isMore bool) {
	asked, err := readRequest(conn, reader)
	if err != nil {
		return false
	}
	raw := func(text string) bool {
		_, err := io.WriteString(conn, text)
		return err == nil
	}
	// a whole answer: its head, and its body but for HEAD
	reply := func(status string, body string, headers ...string) bool {
		text := "HTTP/1.1 " + status + "\r\nServer: cases\r\n"
		for _, header := range headers {
			text += header + "\r\n"
		}
		text += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
		if asked.method != "HEAD" {
			text += body
		}
		return raw(text) && asked.version == "HTTP/1.1"
	}
	hang := func(byteCount int) {
		if self.OnHang != nil {
			self.OnHang(conn.RemoteAddr().String(), byteCount)
		}
		_, _ = io.Copy(io.Discard, conn)
	}
	first, rest, _ := strings.Cut(strings.TrimPrefix(asked.path, "/"), "/")
	const plain = "Content-Type: text/plain"
	switch first {
	case "echo":
		return reply("200 OK", asked.head+string(asked.body), plain)
	case "hello":
		return reply("200 OK", "hello\n", plain)
	case "pages":
		return reply("200 OK", "page "+rest+"\n", plain)
	case "status":
		return reply(rest+" Because", "status "+rest+"\n", plain)
	case "redirect":
		body := "moved\n"
		headers := []string{plain, "Location: " + asked.query.Get("to")}
		for _, cookie := range asked.query["cookie"] {
			headers = append(headers, "Set-Cookie: "+cookie)
		}
		return reply(rest+" Moved", body, headers...)
	case "circle":
		return reply("302 Found", "", "Location: /circle")
	case "cookie":
		headers := []string{plain}
		for _, cookie := range asked.query["set"] {
			headers = append(headers, "Set-Cookie: "+cookie)
		}
		return reply("200 OK", "cookie: "+asked.headers["cookie"]+"\n", headers...)
	case "headers":
		return reply("200 OK", "ok\n", "Content-Type: application/json; charset=utf-8", "X-One: 1", "x-two:  two words ", "X-Many: a", "X-Quote: \"q\"\\", "X-Many: b", "X-Empty:")
	case "interim":
		return raw("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n") && reply("200 OK", "done\n", plain)
	case "dated":
		if asked.headers["if-modified-since"] == "Tue, 01 Dec 2026 10:00:00 GMT" {
			return raw("HTTP/1.1 304 Not Modified\r\nServer: cases\r\n\r\n")
		}
		return reply("200 OK", "dated\n", plain, "Last-Modified: Tue, 01 Dec 2026 10:00:00 GMT")
	case "etag":
		if asked.headers["if-none-match"] == `"v1"` {
			return raw("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n")
		}
		return reply("200 OK", "tagged\n", plain, `ETag: "v1"`)
	case "named":
		return reply("200 OK", "named\n", plain, "Content-Disposition: "+asked.query.Get("as"))
	case "range":
		return self.replyRange(asked, reply)
	case "size":
		size, _ := strconv.Atoi(rest)
		return reply("200 OK", strings.Repeat("0123456789", size/10+1)[:size], "Content-Type: application/octet-stream")
	case "packed":
		body, _ := packed(rest, asked.query.Get("text"))
		return reply("200 OK", body, plain, "Content-Encoding: "+strings.TrimPrefix(rest, "bare-"))
	case "torn":
		body, _ := packed(rest, strings.Repeat("some words that pack ", 50))
		return reply("200 OK", body[:len(body)/2], plain, "Content-Encoding: "+rest)
	case "claimed":
		return reply("200 OK", "not packed\n", plain, "Content-Encoding: "+rest)
	case "chunked":
		return raw("HTTP/1.1 200 OK\r\nServer: cases\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none\n\r\n5;name=x\r\ntwo!\n\r\n0\r\nX-Trailer: end\r\n\r\n")
	case "chunk-cut":
		raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none\n\r\nff\r\ntwo\n")
	case "chunk-bad":
		raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\none\n")
	case "short":
		raw("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort")
	case "unsized":
		raw("HTTP/1.0 200 OK\r\nServer: cases\r\n\r\nuntil the end\n")
	case "nothing":
	case "garbage":
		raw("this is no HTTP\r\nat all\r\n")
	case "colonless":
		raw("HTTP/1.1 200 OK\r\nno colon here\r\n\r\nbody\n")
	case "folded":
		return raw("HTTP/1.1 200 OK\r\nX-Folded: one\r\n  two\r\nContent-Length: 3\r\n\r\nok\n")
	case "head-long":
		raw("HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Fill: "+strings.Repeat("f", 1000)+"\r\n", 400) + "\r\n")
	case "bad-length":
		raw("HTTP/1.1 200 OK\r\nContent-Length: many\r\n\r\nbody\n")
	case "flaky":
		times, _ := strconv.Atoi(rest)
		if self.count(asked.path) <= times {
			headers := []string{plain}
			if after := asked.query.Get("after"); after != "" {
				headers = append(headers, "Retry-After: "+after)
			}
			return reply("503 Busy", "busy\n", headers...)
		}
		return reply("200 OK", "well\n", plain)
	case "hang":
		hang(0)
	case "stall":
		const text = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst"
		if raw(text) {
			hang(len(text))
		}
	default:
		return reply("404 Not Found", "no such page\n", plain)
	}
	return false
}

func (self *Server) count(path string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pathCounts[path]++
	return self.pathCounts[path]
}

// Ten digits, or those that a Range header asks for.
func (self *Server) replyRange(asked *request, reply func(status string, body string, headers ...string) bool) bool {
	const body = "0123456789"
	bounds, ok := strings.CutPrefix(asked.headers["range"], "bytes=")
	if !ok || strings.Contains(bounds, ",") || asked.query.Has("not") {
		return reply("200 OK", body, "Content-Type: text/plain")
	}
	fromText, toText, _ := strings.Cut(bounds, "-")
	from, fromErr := strconv.Atoi(fromText)
	to, toErr := strconv.Atoi(toText)
	if fromErr != nil {
		from, to = len(body)-to, len(body)-1
	} else if toErr != nil {
		to = len(body) - 1
	}
	if len(body) <= from {
		return reply("416 Range Not Satisfiable", "no such range\n", fmt.Sprintf("Content-Range: bytes */%d", len(body)))
	}
	to = min(to, len(body)-1)
	return reply("206 Partial Content", body[from:to+1], "Content-Type: text/plain", fmt.Sprintf("Content-Range: bytes %d-%d/%d", from, to, len(body)))
}

func packed(name string, text string) (string, error) {
	buffer := &bytes.Buffer{}
	writer, err := io.WriteCloser(nil), error(nil)
	switch name {
	case "gzip":
		writer = gzip.NewWriter(buffer)
	case "deflate":
		writer = zlib.NewWriter(buffer)
	case "bare-deflate":
		writer, err = flate.NewWriter(buffer, flate.DefaultCompression)
	case "br":
		writer = brotli.NewWriter(buffer)
	case "zstd":
		writer, err = zstd.NewWriter(buffer)
	default:
		return text, nil
	}
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(writer, text); err != nil {
		return "", err
	}
	err = writer.Close()
	return buffer.String(), err
}
