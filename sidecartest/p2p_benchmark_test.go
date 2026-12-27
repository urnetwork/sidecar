package sidecartest

// What a direct route between two devices of one network gives over the relay (owner decision 296, FS-126): the delay of
// a call, a stream's throughput, and the bytes the relay still carries, each on the same pair, session and protocol, with
// only the route changed as connect changes it. The delays are the benchmark's: 30 ms each way over the relay, a
// platform in another country, and 2 ms each way direct, one house's Wi-Fi.
//
//	go test -run '^$' -bench BenchmarkPeerRoute -benchtime 20x ./sidecartest

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

const (
	benchmarkRelayDelay     = 30 * time.Millisecond
	benchmarkDirectDelay    = 2 * time.Millisecond
	benchmarkStreamMibCount = 4
)

func BenchmarkPeerRoute(b *testing.B) {
	for _, route := range []struct {
		name string
		link LinkConditions
	}{
		{"relay", LinkConditions{Delay: benchmarkRelayDelay}},
		{"direct", LinkConditions{Delay: benchmarkDirectDelay, TransportType: connect.TransportTypeP2p}},
	} {
		b.Run(route.name, func(b *testing.B) {
			net := NewNet(b.Context(), nil)
			b.Cleanup(net.Close)
			sidecars, _, err := net.AddSubprotocolSidecarsWith(testP2pSettings, "laptop", "desktop")
			if err != nil {
				b.Fatal(err)
			}
			laptop, desktop := sidecars[0], sidecars[1]
			desktopId := sidecar.Id(desktop.ClientId())
			if _, err := desktop.Subprotocol().Handle(testSubprotocolCallType, func(ctx context.Context, request *sidecar.SubprotocolRequest) ([]byte, error) {
				return bytes.Clone(request.Body), nil
			}, nil); err != nil {
				b.Fatal(err)
			}
			arrived := make(chan int64, 1)
			if _, err := desktop.Subprotocol().Listen("benchmark", func(ctx context.Context, incoming *sidecar.StreamIncoming) error {
				// a stream carries nothing before the answer
				go func() {
					defer incoming.Stream.Close()
					count, _ := io.Copy(io.Discard, io.LimitReader(incoming.Stream, benchmarkStreamMibCount*1024*1024))
					arrived <- count
				}()
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			call := func() {
				if _, err := laptop.Subprotocol().Call(b.Context(), desktopId, testSubprotocolCallType, []byte("a call"), nil); err != nil {
					b.Fatal(err)
				}
			}
			// Hello and the stream lane's rekey run on the relay, before the route is set
			if err := laptop.Subprotocol().EnsureHello(b.Context(), desktopId); err != nil {
				b.Fatal(err)
			}
			call()
			net.SetLink(laptop.ClientId(), desktop.ClientId(), &route.link)
			net.SetLink(desktop.ClientId(), laptop.ClientId(), &route.link)
			call()
			relayedBefore := net.CarrierByteCount(connect.TransportTypeH1)
			b.ResetTimer()
			for range b.N {
				call()
			}
			callTime := b.Elapsed() / time.Duration(b.N)

			body := bytes.Repeat([]byte("0123456789abcdef"), 4*1024)
			start := time.Now()
			stream, err := laptop.Subprotocol().OpenStream(b.Context(), desktopId, &sidecar.StreamOpenRequest{Target: "benchmark"})
			if err != nil {
				b.Fatal(err)
			}
			for sent := 0; sent < benchmarkStreamMibCount*1024*1024; sent += len(body) {
				if _, err := stream.Write(body); err != nil {
					b.Fatal(err)
				}
			}
			if count := <-arrived; count != benchmarkStreamMibCount*1024*1024 {
				b.Fatalf("%d bytes arrived", count)
			}
			streamTime := time.Since(start)
			stream.Close()
			b.StopTimer()
			b.ReportMetric(float64(callTime.Microseconds())/1000, "ms/call")
			b.ReportMetric(benchmarkStreamMibCount/streamTime.Seconds(), "MiB/s")
			b.ReportMetric(float64(net.CarrierByteCount(connect.TransportTypeH1)-relayedBefore)/(1024*1024), "MiB-relayed")
			b.ReportMetric(0, "ns/op")
		})
	}
}
