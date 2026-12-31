package curl

import (
	"fmt"
	"slices"
	"strings"
)

// The options that --help shows, a line each, and those that --help all adds.
var helpLines = []struct {
	names string
	value string
	text  string
	// Shown by --help alone.
	isMain bool
}{
	{"-d, --data", "<data>", "Send data, with POST; @file reads it from a file", true},
	{"    --data-binary", "<data>", "Send data as it is, line ends too", false},
	{"    --data-raw", "<data>", "Send data, and take an @ as a letter", false},
	{"    --data-urlencode", "<data>", "Send data, percent-encoded", false},
	{"    --json", "<data>", "Send data as JSON, with its headers", true},
	{"-F, --form", "<name=content>", "Send a form's field; name=@file sends a file", true},
	{"    --form-string", "<name=string>", "Send a form's field as it is written", false},
	{"-T, --upload-file", "<file>", "Send a file, with PUT; - reads the standard input", true},
	{"-G, --get", "", "Put -d's data into the address, and use GET", false},
	{"    --url-query", "<data>", "Add to the address's query", false},
	{"-X, --request", "<method>", "Use this method", true},
	{"-H, --header", "<header/@file>", "Send a header", true},
	{"-A, --user-agent", "<name>", "Say this User-Agent", true},
	{"-e, --referer", "<URL>", "Say this Referer", false},
	{"-u, --user", "<user:password>", "Sign in, for this host alone", true},
	{"    --oauth2-bearer", "<token>", "Sign in with a token, for this host alone", false},
	{"-b, --cookie", "<data|file>", "Send cookies: a=b, or a file of them", true},
	{"-c, --cookie-jar", "<file>", "Write the cookies to a file at the end", true},
	{"-L, --location", "", "Follow redirects", true},
	{"    --max-redirs", "<count>", "Follow so many at most", false},
	{"-o, --output", "<file>", "Write to a file", true},
	{"-O, --remote-name", "", "Write to a file named as in the address", true},
	{"-J, --remote-header-name", "", "With -O, take the name that the server gives", false},
	{"    --output-dir", "<dir>", "Write files into this folder", false},
	{"    --create-dirs", "", "Make the folders that -o needs", false},
	{"-C, --continue-at", "<offset>", "Go on with a file; - looks how far it is", false},
	{"-r, --range", "<range>", "Get some bytes of it only", false},
	{"-R, --remote-time", "", "Give the file the server's time", false},
	{"-z, --time-cond", "<time>", "Only if it is newer than a time or a file", false},
	{"    --compressed", "", "Ask for it packed, and unpack it", true},
	{"-i, --show-headers", "", "Write the answer's headers too", true},
	{"-I, --head", "", "Get the headers only", true},
	{"-D, --dump-header", "<file>", "Write the headers to a file", false},
	{"-w, --write-out", "<format>", "Write facts at the end: '%{http_code}'", true},
	{"-f, --fail", "", "Fail with status 22 from HTTP 400 on", true},
	{"    --fail-with-body", "", "The same, and write the body", false},
	{"-s, --silent", "", "Say nothing", true},
	{"-S, --show-error", "", "With -s, say errors", true},
	{"-v, --verbose", "", "Say what is sent and answered", true},
	{"-m, --max-time", "<seconds>", "End after this time", true},
	{"    --connect-timeout", "<seconds>", "End if it hasn't connected by then", false},
	{"    --max-filesize", "<bytes>", "Take no more than this", false},
	{"    --retry", "<count>", "Try again after a timeout, or HTTP 408, 429, 5xx", true},
	{"    --retry-delay", "<seconds>", "Wait this long between tries", false},
	{"    --retry-all-errors", "", "Try again after any error", false},
	{"-k, --insecure", "", "Take any certificate, of your own computer and network alone", false},
	{"-Z, --parallel", "", "Run several at once", false},
	{"-:, --next", "", "Begin another request, with its own options", false},
	{"-K, --config", "<file>", "Read options from a file", false},
	{"-g, --globoff", "", "Take {} and [] in an address as they are", false},
}

// What --help shows: the usual options, or all with a word after it.
func helpText(category string) string {
	text := strings.Builder{}
	if category != "" {
		if made := options()[strings.TrimLeft(category, "-")]; made != nil {
			category = "--" + made.name
			for _, line := range helpLines {
				if strings.HasSuffix(line.names, category) {
					return fmt.Sprintf("%s %s  %s\n", strings.TrimSpace(line.names), line.value, line.text)
				}
			}
			switch {
			case made.refusal != "":
				return category + " isn't here: " + made.refusal + "\n"
			case made.isIdle || made.isOld:
				return category + " is taken, and has no effect here\n"
			}
			return category + " works as in curl " + Version + "\n"
		}
	}
	text.WriteString("Usage: curl [options...] <url>\n")
	for _, line := range helpLines {
		if line.isMain || category != "" {
			fmt.Fprintf(&text, " %-42s %s\n", strings.TrimRight(line.names+" "+line.value, " "), line.text)
		}
	}
	if category == "" {
		text.WriteString("\nThese are the usual options. 'curl --help all' has more, and 'curl --manual' says what is different here.\n" +
			"For a page's text rather than its bytes: ur fetch <url>\n")
		return text.String()
	}
	named := func(fits func(*option) bool) string {
		names := []string{}
		for name, made := range options() {
			if fits(made) {
				names = append(names, "--"+name)
			}
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	shown := map[string]bool{}
	for _, line := range helpLines {
		shown[line.names[strings.LastIndex(line.names, "--")+2:]] = true
	}
	works := func(made *option) bool { return made.refusal == "" && !made.isIdle && !made.isOld }
	text.WriteString("\nThese work too: " + named(func(made *option) bool { return works(made) && !shown[made.name] }) + "\n")
	text.WriteString("\nThese are taken, and have no effect here: " + named(func(made *option) bool { return made.isIdle }) + "\n")
	text.WriteString("\nThese aren't here, and each says what to do instead: " + named(func(made *option) bool { return made.refusal != "" }) + "\n")
	return text.String()
}

func manualText() string {
	return `This is curl for ur bash. It does what curl ` + Version + ` does over HTTP and HTTPS: the same options, the same bytes, the
same words and the same exit statuses. https://curl.se/docs/manpage.html has them all.

curl gives what a site sends: bytes, headers, files and APIs. For a page's text there is ur fetch <url>.

What is different here:
  Each request has a connection of its own, over HTTP/1.1, and there is no progress meter.
  One answer takes up to 64 MB. More ends with status 63, and -r gets the rest.
  Certificates are always checked. -k is for an address of your own computer or network alone, from your own terminal.
  Cookies of -b "a=b" stay with the host they were given for, as passwords do.
  -u needs its password after the colon, since no one is asked for it.
  No .curlrc is read. -K reads a file of options.
  Status 9 says that the address isn't one that may be asked from here, and why.

curl --help all has the options.
`
}

func versionText() string {
	return "curl " + Version + " (ur bash) libcurl/" + Version + "\n" +
		"Protocols: http https\nFeatures: brotli IDN IPv6 Largefile libz PSL SSL threadsafe zstd\n"
}
