// Go's own network in a Go app, without a word of ur: an address outside is dialled by the app around the file, one of
// the program's own stays in it, and the public certificates are there for https.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

func get(url string) {
	response, err := http.Get(url)
	if err != nil {
		fmt.Println("get:", err)
		return
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	fmt.Println(response.StatusCode, string(body), err)
}

func main() {
	get("http://example.com/hello")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go http.Serve(listener, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, "its own ", request.URL.Path)
	}))
	get("http://" + listener.Addr().String() + "/here")

	conn, err := net.Dial("tcp", "example.com:http")
	if err != nil {
		panic(err)
	}
	conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	_, err = conn.Read(make([]byte, 1))
	timeout := net.Error(nil)
	fmt.Println(conn.RemoteAddr(), errors.As(err, &timeout) && timeout.Timeout(), conn.Close())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = (&net.Dialer{}).DialContext(ctx, "tcp", "never.example:80")
	fmt.Println("given up:", errors.Is(err, context.DeadlineExceeded))
	_, err = net.Dial("tcp", "refused.example:80")
	fmt.Println("refused:", err)

	roots, err := x509.SystemCertPool()
	if err != nil {
		panic(err)
	}
	fmt.Println("certificates:", 100 < len(roots.Subjects()))
}
