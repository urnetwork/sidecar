package main

import (
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
)

// The client of a command that calls URnetwork's own hosts outside any Sidecar, as the sign-in and the sign-up do: the
// computer's routes and proxy, and §6.9's rule for the TLS (sidecar.NewServiceTlsTransport), since a call carries a
// network's or an agent's credential. timeout bounds a whole call, 0 leaving that to the call's context.
func urServiceHttpClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: sidecar.NewServiceTlsTransport(http.DefaultTransport.(*http.Transport)),
	}
}
