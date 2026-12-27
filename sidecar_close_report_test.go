//go:build !sidecar_http && !js

package sidecar

// The contract reports a Sidecar's client sends as it closes.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// What a closing client's report asks of api, connect's own path for a control sent out of band.
const closeReportTestPath = "/connect/control"

// A platform whose clients report to api as they end, by the strategy the Sidecar gave them and under no context of
// their own, as connect's contract manager reports the contracts of a closed client.
type closeReportTestPlatform struct {
	*testSidecarPlatform
	reports chan error
}

// The client, whose close reports to api after the Sidecar let it go.
func (self *closeReportTestPlatform) OpenClient(ctx context.Context, args *SidecarPlatformClientArgs) (*SidecarPlatformClient, error) {
	client, err := self.testSidecarPlatform.OpenClient(ctx, args)
	if err != nil {
		return nil, err
	}
	closeClient := client.CloseAndWait
	client.CloseAndWait = func(closeCtx context.Context) error {
		err := closeClient(closeCtx)
		_, reportErr := connect.HttpPostWithStrategyRaw(context.Background(), args.ClientStrategy, args.ApiUrl+closeReportTestPath, []byte("{}"), args.Auth.ByJwt)
		self.reports <- reportErr
		return err
	}
	return client, nil
}

// Closes a running Sidecar whose client reports to api as it ends, and answers what the report came to. api serves
// every request the Sidecar makes.
func closeWithReport(t *testing.T, api http.Handler, configure func(settings *SidecarSettings)) error {
	t.Helper()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	instance, enrollment := newTestEnrolledInstance(t)
	platform := &closeReportTestPlatform{testSidecarPlatform: newTestSidecarPlatform(), reports: make(chan error, 1)}
	settings := testSidecarSettings(platform)
	settings.ApiUrl = "http://api.example"
	settings.Connect.ClientStrategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}
	configure(settings)
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	platform.awaitOpened(t, 1)
	closeCtx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
	defer cancel()
	if err := sidecar.CloseAndWait(closeCtx); err != nil {
		t.Fatalf("the Sidecar did not close: %v", err)
	}
	select {
	case err := <-platform.reports:
		return err
	case <-closeCtx.Done():
		t.Fatal("the closed client reported nothing")
		return nil
	}
}

// A Sidecar's last client reaches api as it ends: the reports of the contracts it closes are what bill the bytes they
// relayed, so the Sidecar's own end does not take the strategy from under them.
func TestSidecarCloseLetsTheClientReport(t *testing.T) {
	var reported atomic.Int32
	err := closeWithReport(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == closeReportTestPath {
			reported.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
	}), func(settings *SidecarSettings) {})
	if err != nil {
		t.Errorf("the closing client's report: %v", err)
	}
	if reported.Load() == 0 {
		t.Error("api never saw the closing client's report")
	}
}

// An api that never answers holds a close no longer than CloseReportTimeout, and the report fails.
func TestSidecarCloseReportEndsAtItsTimeout(t *testing.T) {
	err := closeWithReport(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		// read whole, so the server sees the client go
		io.Copy(io.Discard, request.Body)
		<-request.Context().Done()
	}), func(settings *SidecarSettings) {
		settings.Connect.CloseReportTimeout = time.Millisecond
		// far past the test's own bound, so only CloseReportTimeout can end the report
		settings.Connect.ClientStrategySettings.ConnectSettings.RequestTimeout = 10 * sidecarTestTimeout
	})
	if err == nil {
		t.Error("a report nobody answered passed")
	}
}

// A close's report needs a bound: none is refused.
func TestCloseReportTimeoutIsPositive(t *testing.T) {
	settings := validSidecarSettings()
	settings.Connect.CloseReportTimeout = 0
	if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
		t.Errorf("no CloseReportTimeout: %v", err)
	}
}
