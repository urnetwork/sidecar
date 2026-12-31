package curl

import (
	"context"
	"os"
	"slices"
	"testing"
)

// Where a cookie goes by its path, as curl 8.7.1 has it: a file's that names no path, and one with no slash first, go
// everywhere at its host, and a site's that names no path below the folder that it came from.
func TestACookieGoesByItsPath(t *testing.T) {
	for _, each := range []struct {
		// What the first answer sets, or what the file has.
		set  string
		file string
		sent []string
	}{
		{file: "Set-Cookie: a=1; domain=site.example\n", sent: []string{"/deep/x", "/a", "/", "/deep/y"}},
		{file: "Set-Cookie: a=1; domain=site.example; path=/deep\n", sent: []string{"/deep/x", "/deep/y"}},
		{file: "Set-Cookie: a=1\n"},
		{file: "site.example\tFALSE\t/\tFALSE\t0\ta\t1\n", sent: []string{"/deep/x", "/a", "/", "/deep/y"}},
		{set: "a=1; Path=foo", sent: []string{"/a", "/", "/deep/y"}},
		{set: "a=1; Path=", sent: []string{"/a", "/", "/deep/y"}},
		{set: "a=1", sent: []string{"/deep/y"}},
		{set: "a=1; Path=/", sent: []string{"/a", "/", "/deep/y"}},
	} {
		sent := []string{}
		run := newTestRun(t, &testSender{answer: func(_ context.Context, request *Request) (string, error) {
			if slices.Contains(request.Headers, "Cookie: a=1") {
				sent = append(sent, request.Target)
			}
			set := ""
			if each.set != "" && request.Target == "/deep/x" {
				set = "Set-Cookie: " + each.set + "\r\n"
			}
			return "HTTP/1.1 200 OK\r\n" + set + "Content-Length: 0\r\n\r\n", nil
		}})
		if err := os.WriteFile(run.files.path("jar"), []byte(each.file), 0o600); err != nil {
			t.Fatal(err)
		}
		const site = "http://site.example"
		if status, _, said := run.run(t.Context(), "-sS", "-b", "jar", site+"/deep/x", site+"/a", site+"/", site+"/deep/y"); status != 0 {
			t.Fatalf("%d %s", status, said)
		}
		if !slices.Equal(sent, each.sent) {
			t.Errorf("%q%q goes to %q, want %q", each.file, each.set, sent, each.sent)
		}
	}
}
