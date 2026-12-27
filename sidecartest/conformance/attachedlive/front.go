//go:build linux

// The release's own host names inside the closed container. The ur that is checked holds the release's list of hosts and no other,
// so this stands at their addresses on the container's loopback, with a certificate that only this container trusts, and passes each
// request on to the test server that has the same service. No request leaves the container: it has no other network.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"

	"github.com/urnetwork/sidecar"
)

// Each host of the release's list to the address of the one with the same place in the test server's list.
func frontHosts(serverListPath string) (map[string]string, error) {
	encoded, err := os.ReadFile(serverListPath)
	if err != nil {
		return nil, err
	}
	servers, err := sidecar.ParseSidecarHostList(encoded)
	if err != nil {
		return nil, err
	}
	released, err := sidecar.SidecarHostListV1()
	if err != nil {
		return nil, err
	}
	if len(released.Hosts) != len(servers.Hosts) {
		return nil, errors.New("the release and the test server list different hosts")
	}
	hosts := map[string]string{}
	for i, host := range released.Hosts {
		if host.Service != servers.Hosts[i].Service {
			return nil, errors.New("the release and the test server list different services")
		}
		hosts[host.Host] = servers.Hosts[i].Address()
	}
	return hosts, nil
}

// Serves until the program ends. trustPath gets the certificates that ur's computers here trust: this one's, and those in serverCaPath.
func serveFront(address string, hosts map[string]string, serverCaPath string, trustPath string) error {
	serverCa, err := os.ReadFile(serverCaPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCa) {
		return errors.New("the server's certificate can't be read")
	}
	names := []string{}
	for name := range hosts {
		names = append(names, name)
	}
	certificate, authority, err := frontCertificate(names)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	if err := os.WriteFile(trustPath, append(authority, serverCa...), 0o644); err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, MaxIdleConnsPerHost: 64, ForceAttemptHTTP2: true}
	front := &httputil.ReverseProxy{
		Transport: transport,
		// a stream reaches its reader as it is written
		FlushInterval: -1,
		ErrorLog:      log.New(os.Stderr, "", log.LstdFlags),
		Rewrite: func(request *httputil.ProxyRequest) {
			name, _, err := net.SplitHostPort(request.In.Host)
			if err != nil {
				name = request.In.Host
			}
			request.SetURL(&url.URL{Scheme: "https", Host: hosts[name]})
		},
	}
	server := &http.Server{Handler: front, ReadHeaderTimeout: 30 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{*certificate}}}
	return server.ServeTLS(listener, "", "")
}

func frontCertificate(names []string) (*tls.Certificate, []byte, error) {
	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	begin, end := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	authority := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "closed container"}, NotBefore: begin, NotAfter: end,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	authorityDer, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		return nil, nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: begin, NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDer, err := x509.CreateCertificate(rand.Reader, leaf, authority, &key.PublicKey, authorityKey)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{leafDer, authorityDer}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDer}), nil
}
