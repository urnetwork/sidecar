// The time functions, deadlines and waits a Go app uses, each of which has to give control back to the host and come
// back at the right time (WASM-10). host.mjs refuses a wait inside the file.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"time"
)

var initSlept = func() time.Duration {
	start := time.Now()
	time.Sleep(20 * time.Millisecond)
	return time.Since(start)
}()

// how late a timer may be: the machine may be busy, but never early
const late = 3 * time.Second

func check(name string, elapsed time.Duration, want time.Duration) {
	if elapsed < want || want+late < elapsed {
		fmt.Printf("FAIL %s: took %v, want %v\n", name, elapsed, want)
		os.Exit(1)
	}
	fmt.Println("ok", name)
}

func fail(name string, err error) {
	fmt.Printf("FAIL %s: %v\n", name, err)
	os.Exit(1)
}

// a listener of connections in memory, as the bridge's are
type pipeListener struct {
	conns chan net.Conn
}

func (self *pipeListener) Accept() (net.Conn, error) { return <-self.conns, nil }
func (self *pipeListener) Close() error              { return nil }
func (self *pipeListener) Addr() net.Addr            { return &net.UnixAddr{Name: "pipe"} }

func main() {
	check("sleep in an initializer", initSlept, 20*time.Millisecond)

	// os/signal's receiver waits for as long as the program runs
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)

	start := time.Now()
	time.Sleep(50 * time.Millisecond)
	check("time.Sleep", time.Since(start), 50*time.Millisecond)

	start = time.Now()
	time.Sleep(300 * time.Microsecond)
	check("a sleep under a millisecond", time.Since(start), 300*time.Microsecond)

	// sleepers of different lengths wake in order
	order := make(chan int, 3)
	wait := sync.WaitGroup{}
	for _, tens := range []int{3, 1, 2} {
		wait.Go(func() {
			time.Sleep(time.Duration(tens) * 30 * time.Millisecond)
			order <- tens
		})
	}
	start = time.Now()
	wait.Wait()
	check("three sleepers", time.Since(start), 90*time.Millisecond)
	if a, b, c := <-order, <-order, <-order; a != 1 || b != 2 || c != 3 {
		fail("order of the sleepers", fmt.Errorf("%d %d %d", a, b, c))
	}

	start = time.Now()
	ticker := time.NewTicker(10 * time.Millisecond)
	for range 5 {
		<-ticker.C
	}
	ticker.Stop()
	check("time.Ticker", time.Since(start), 50*time.Millisecond)

	start = time.Now()
	fired := make(chan struct{})
	time.AfterFunc(20*time.Millisecond, func() { close(fired) })
	<-fired
	check("time.AfterFunc", time.Since(start), 20*time.Millisecond)

	stopped := time.AfterFunc(time.Hour, func() { fail("a stopped timer", errors.New("it fired")) })
	if !stopped.Stop() {
		fail("Timer.Stop", errors.New("it had fired"))
	}

	start = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	select {
	case <-ctx.Done():
	case <-time.After(time.Hour):
	}
	cancel()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		fail("context.WithTimeout", ctx.Err())
	}
	check("context.WithTimeout", time.Since(start), 30*time.Millisecond)

	start = time.Now()
	near, far := net.Pipe()
	near.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := near.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		fail("a read deadline", err)
	}
	check("a read deadline", time.Since(start), 30*time.Millisecond)
	near.Close()
	far.Close()

	serve()

	// a collection starts workers of its own, and they end too
	runtime.GC()
	time.Sleep(time.Millisecond)
	fmt.Println("ok all")
	defer fmt.Println("ok deferred")
}

// http.Serve over a listener in memory, with a handler that waits, a client timeout and a server's read timeout.
func serve() {
	listener := &pipeListener{conns: make(chan net.Conn)}
	// on a busy machine a request may come later than a short timeout, so only the last check's server has one
	server := &http.Server{
		ReadHeaderTimeout: late,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				select {
				case <-r.Context().Done():
				case <-time.After(time.Hour):
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
			io.Copy(w, strings.NewReader("hello "+r.URL.Path[1:]))
		}),
	}
	go server.Serve(listener)
	dial := func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		listener.conns <- far
		return near, nil
	}
	client := &http.Client{Transport: &http.Transport{DialContext: dial}}
	start := time.Now()
	wait := sync.WaitGroup{}
	for i := range 20 {
		wait.Go(func() {
			response, err := client.Get(fmt.Sprintf("http://app/%d", i))
			if err != nil {
				fail("http.Get", err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != fmt.Sprintf("hello %d", i) {
				fail("http.Get", fmt.Errorf("%q, %v", body, err))
			}
		})
	}
	wait.Wait()
	check("http.Serve", time.Since(start), 5*time.Millisecond)

	start = time.Now()
	client.Timeout = 50 * time.Millisecond
	if _, err := client.Get("http://app/slow"); !os.IsTimeout(err) {
		fail("http.Client.Timeout", err)
	}
	check("http.Client.Timeout", time.Since(start), 50*time.Millisecond)

	// a visitor who opens a connection and sends nothing is dropped by the server's own deadline
	impatient := &pipeListener{conns: make(chan net.Conn)}
	go (&http.Server{ReadHeaderTimeout: 40 * time.Millisecond, Handler: server.Handler}).Serve(impatient)
	start = time.Now()
	idle, far := net.Pipe()
	impatient.conns <- far
	if _, err := io.ReadAll(idle); err != nil {
		fail("ReadHeaderTimeout", err)
	}
	check("ReadHeaderTimeout", time.Since(start), 40*time.Millisecond)
}
