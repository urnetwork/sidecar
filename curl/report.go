package curl

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What is known of a transfer once it is over, which -w writes.
type report struct {
	clock Clock
	// The address as it was given, and the last that was asked.
	input     string
	effective string
	number    int
	fileName  string
	failure   *Failure

	method  string
	scheme  string
	referer string
	version string
	code    int
	names   []string
	values  []string
	// Where a redirect leads that wasn't followed.
	redirectUrl string
	contentType string
	changed     time.Time
	retryAfter  time.Duration
	// The answer has nothing new, by -z or a tag.
	isUnmet bool

	redirects   int
	retries     int
	connections int
	remote      netip.AddrPort
	// Reply.CertificateFault.
	certificateFault int
	local            netip.AddrPort

	requestCount int64
	headCount    int64
	sentCount    int64
	bodyCount    int64
	bodyLength   int64
	hasLength    bool

	// When the transfer began, and the last of its requests did, whose connection stands since connected.
	start     time.Time
	hopStart  time.Time
	connected time.Time
	// The first byte of this request's answer came.
	isAnswered bool
	// How long it took to each of its points, over all its requests.
	lookupTook  time.Duration
	connectTook time.Duration
	secureTook  time.Duration
	beginTook   time.Duration
	sendTook    time.Duration
	answerTook  time.Duration
	end         time.Time
}

// Begins the next request of the transfer.
func (self *report) beginRequest(now time.Time) {
	self.hopStart, self.connected = now, time.Time{}
	self.bodyCount, self.bodyLength, self.hasLength, self.sentCount = 0, 0, false, 0
	self.redirectUrl, self.isAnswered = "", false
	self.clearHeaders()
}

func (self *report) clearHeaders() { self.names, self.values = nil, nil }

// Takes the times of a connection.
func (self *report) takeReply(reply *Reply, now time.Time) {
	self.connections++
	self.remote, self.local, self.connected = reply.Remote, reply.Local, reply.Connected
	self.certificateFault = reply.CertificateFault
	if self.connected.IsZero() {
		self.connected = now
	}
	since := func(at time.Time) time.Duration {
		if at.IsZero() {
			return 0
		}
		return max(0, at.Sub(self.hopStart))
	}
	self.lookupTook += since(reply.Resolved)
	self.connectTook += since(self.connected)
	self.secureTook += since(reply.Secured)
	self.beginTook += since(now)
	self.sendTook += since(now)
}

// Takes what an answer's head says.
func (self *report) take(answer *answerHead, now time.Time) {
	self.names, self.values = answer.names, answer.values
	self.contentType, self.changed, self.retryAfter = answer.last("Content-Type"), time.Time{}, 0
	if at, err := http.ParseTime(answer.last("Last-Modified")); err == nil {
		self.changed = at
	}
	if text := answer.last("Retry-After"); text != "" {
		if seconds, err := strconv.ParseInt(text, 10, 32); err == nil && 0 < seconds {
			self.retryAfter = min(time.Duration(seconds)*time.Second, 6*time.Hour)
		} else if at, err := http.ParseTime(text); err == nil {
			self.retryAfter = min(max(0, at.Sub(now)), 6*time.Hour)
		}
	}
}

// Writes one variable: its name and value with asJson, and else the value alone.
type reportWriter func(report *report, asJson bool) string

func textVariable(value func(*report) (string, bool)) reportWriter {
	return func(report *report, asJson bool) string {
		text, ok := value(report)
		switch {
		case !asJson:
			return text
		case !ok:
			return "null"
		}
		return quoteJson(text)
	}
}

func numberVariable(value func(*report) int64) reportWriter {
	return func(report *report, asJson bool) string { return strconv.FormatInt(value(report), 10) }
}

func codeVariable(value func(*report) int64) reportWriter {
	return func(report *report, asJson bool) string {
		if asJson {
			return strconv.FormatInt(value(report), 10)
		}
		return fmt.Sprintf("%03d", value(report))
	}
}

func timeVariable(value func(*report) time.Duration) reportWriter {
	return func(report *report, asJson bool) string {
		took := value(report).Microseconds()
		return fmt.Sprintf("%d.%06d", took/1e6, took%1e6)
	}
}

// One part of an address: that which was given, or with isLast the last that was asked.
func addressVariable(isLast bool, part func(*address) (string, bool)) reportWriter {
	return textVariable(func(report *report) (string, bool) {
		text := report.input
		if isLast {
			text = report.effective
		}
		parsed, err := parseAddress(text, addressRules{keepsDots: true})
		if err != nil {
			return "", false
		}
		return part(parsed)
	})
}

type reportVariable struct {
	name  string
	write reportWriter
}

// In the order in which %{json} has them, which is curl's.
var reportVariables = func() []reportVariable {
	zero := numberVariable(func(*report) int64 { return 0 })
	set := func(text string) (string, bool) { return text, text != "" }
	speed := func(count int64, took time.Duration) int64 {
		if took < time.Microsecond {
			return count
		}
		return int64(float64(count) / took.Seconds())
	}
	total := func(report *report) time.Duration { return report.end.Sub(report.start) }
	made := []reportVariable{
		{"certs", textVariable(func(*report) (string, bool) { return "", true })},
		{"conn_id", numberVariable(func(report *report) int64 { return int64(max(0, report.connections-1)) })},
		{"content_type", textVariable(func(report *report) (string, bool) { return set(report.contentType) })},
		{"errormsg", textVariable(func(report *report) (string, bool) {
			if report.failure == nil {
				return "", false
			}
			return report.failure.Error(), true
		})},
		{"exitcode", numberVariable(func(report *report) int64 {
			if report.failure == nil {
				return 0
			}
			return int64(report.failure.Status)
		})},
		{"filename_effective", textVariable(func(report *report) (string, bool) { return set(report.fileName) })},
		{"ftp_entry_path", textVariable(func(*report) (string, bool) { return "", false })},
		{"http_code", codeVariable(func(report *report) int64 { return int64(report.code) })},
		{"http_connect", codeVariable(func(*report) int64 { return 0 })},
		{"http_version", textVariable(func(report *report) (string, bool) { return cmp.Or(report.version, "0"), true })},
		{"local_ip", textVariable(func(report *report) (string, bool) { return shownAddress(report.local), true })},
		{"local_port", numberVariable(func(report *report) int64 { return int64(report.local.Port()) })},
		{"method", textVariable(func(report *report) (string, bool) { return set(report.method) })},
		{"num_certs", zero},
		{"num_connects", numberVariable(func(report *report) int64 { return int64(report.connections) })},
		{"num_headers", numberVariable(func(report *report) int64 { return int64(len(report.names)) })},
		{"num_redirects", numberVariable(func(report *report) int64 { return int64(report.redirects) })},
		{"num_retries", numberVariable(func(report *report) int64 { return int64(report.retries) })},
		{"proxy_ssl_verify_result", zero},
		{"proxy_used", zero},
		{"redirect_url", textVariable(func(report *report) (string, bool) { return set(report.redirectUrl) })},
		{"referer", textVariable(func(report *report) (string, bool) { return set(report.referer) })},
		{"remote_ip", textVariable(func(report *report) (string, bool) { return shownAddress(report.remote), true })},
		{"remote_port", numberVariable(func(report *report) int64 { return int64(report.remote.Port()) })},
		{"response_code", codeVariable(func(report *report) int64 { return int64(report.code) })},
		{"scheme", textVariable(func(report *report) (string, bool) { return set(report.scheme) })},
		{"size_download", numberVariable(func(report *report) int64 { return report.bodyCount })},
		{"size_header", numberVariable(func(report *report) int64 { return report.headCount })},
		{"size_request", numberVariable(func(report *report) int64 { return report.requestCount })},
		{"size_upload", numberVariable(func(report *report) int64 { return report.sentCount })},
		{"speed_download", numberVariable(func(report *report) int64 { return speed(report.bodyCount, total(report)) })},
		{"speed_upload", numberVariable(func(report *report) int64 { return speed(report.sentCount, total(report)) })},
		{"ssl_verify_result", numberVariable(func(report *report) int64 { return int64(report.certificateFault) })},
		{"time_appconnect", timeVariable(func(report *report) time.Duration { return report.secureTook })},
		{"time_connect", timeVariable(func(report *report) time.Duration { return report.connectTook })},
		{"time_namelookup", timeVariable(func(report *report) time.Duration { return report.lookupTook })},
		{"time_posttransfer", timeVariable(func(report *report) time.Duration { return report.sendTook })},
		{"time_pretransfer", timeVariable(func(report *report) time.Duration { return report.beginTook })},
		{"time_queue", timeVariable(func(*report) time.Duration { return 0 })},
		{"time_redirect", timeVariable(func(report *report) time.Duration {
			if report.redirects == 0 {
				return 0
			}
			return report.hopStart.Sub(report.start)
		})},
		{"time_starttransfer", timeVariable(func(report *report) time.Duration { return report.answerTook })},
		{"time_total", timeVariable(total)},
		{"tls_earlydata", zero},
		{"url", textVariable(func(report *report) (string, bool) { return report.input, true })},
	}
	parts := []struct {
		name string
		part func(*address) (string, bool)
	}{
		{"fragment", func(parsed *address) (string, bool) { return parsed.fragment, parsed.hasFragment }},
		{"host", func(parsed *address) (string, bool) { return parsed.shownHost(), true }},
		{"options", func(*address) (string, bool) { return "", false }},
		{"password", func(parsed *address) (string, bool) { return parsed.password, parsed.hasPassword }},
		{"path", func(parsed *address) (string, bool) { return cmp.Or(parsed.path, "/"), true }},
		{"port", func(parsed *address) (string, bool) { return strconv.Itoa(int(parsed.portNumber())), true }},
		{"query", func(parsed *address) (string, bool) { return parsed.query, parsed.hasQuery }},
		{"scheme", func(parsed *address) (string, bool) { return parsed.scheme, true }},
		{"user", func(parsed *address) (string, bool) { return parsed.user, parsed.hasUser }},
		{"zoneid", func(*address) (string, bool) { return "", false }},
	}
	for _, one := range parts {
		made = append(made, reportVariable{"url." + one.name, addressVariable(false, one.part)})
	}
	made = append(made, reportVariable{"url_effective", textVariable(func(report *report) (string, bool) { return report.effective, true })})
	for _, one := range parts {
		made = append(made, reportVariable{"urle." + one.name, addressVariable(true, one.part)})
	}
	return append(made,
		reportVariable{"urlnum", numberVariable(func(report *report) int64 { return int64(report.number) })},
		reportVariable{"xfer_id", zero},
	)
}()

func shownAddress(address netip.AddrPort) string {
	if !address.IsValid() {
		return ""
	}
	return address.Addr().String()
}

// Writes what -w asks for.
func (self *run) writeOut(ctx context.Context, format string, report *report) {
	to := io.Writer(self.args.Stdout)
	opened := File(nil)
	closeOpened := func() {
		if opened != nil {
			opened.Close()
			opened = nil
		}
	}
	defer closeOpened()
	text := strings.Builder{}
	flush := func() {
		_, _ = io.WriteString(to, text.String())
		text.Reset()
	}
	defer flush()
	// the words of %name{words}, and what follows them
	inBraces := func(rest string, opening string) (words string, after string, ok bool) {
		if rest, ok = strings.CutPrefix(rest, opening); !ok {
			return "", "", false
		}
		return strings.Cut(rest, "}")
	}
	for format != "" {
		if format[0] == '\\' && 1 < len(format) {
			if at := strings.IndexByte("rnt", format[1]); at != -1 {
				text.WriteByte("\r\n\t"[at])
			} else {
				text.WriteString(format[:2])
			}
			format = format[2:]
			continue
		}
		if format[0] != '%' || len(format) == 1 {
			text.WriteByte(format[0])
			format = format[1:]
			continue
		}
		if format[1] == '%' {
			text.WriteByte('%')
			format = format[2:]
			continue
		}
		if name, after, ok := inBraces(format, "%header{"); ok {
			for i, known := range report.names {
				if strings.EqualFold(known, name) {
					text.WriteString(report.values[i])
					break
				}
			}
			format = after
			continue
		}
		if name, after, ok := inBraces(format, "%output{"); ok {
			flush()
			flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
			if rest, isMore := strings.CutPrefix(name, ">>"); isMore {
				name, flag = rest, os.O_WRONLY|os.O_CREATE|os.O_APPEND
			}
			if file, err := self.args.Files.Open(ctx, name, flag); err == nil {
				closeOpened()
				opened, to = file, file
			} else {
				self.warn("Failed to open %s: %s", name, reasonText(err))
			}
			format = after
			continue
		}
		name, after, ok := inBraces(format, "%{")
		if !ok {
			cut := 2
			for _, opening := range []string{"%header{", "%output{"} {
				if strings.HasPrefix(format, opening) {
					cut = len(opening)
				}
			}
			text.WriteString(format[:cut])
			format = format[cut:]
			continue
		}
		format = after
		switch name {
		case "onerror":
			if report.failure == nil {
				return
			}
		case "stdout", "stderr":
			flush()
			closeOpened()
			if to = self.args.Stdout; name == "stderr" {
				to = self.stderr
			}
		case "json":
			text.WriteString(report.json())
		case "header_json":
			text.WriteString(report.headerJson())
		default:
			at := slices.IndexFunc(reportVariables, func(known reportVariable) bool { return strings.EqualFold(known.name, name) })
			if at < 0 {
				self.print("curl: unknown --write-out variable: '" + name + "'\n")
				continue
			}
			text.WriteString(reportVariables[at].write(report, false))
		}
	}
}

func (self *report) json() string {
	text := strings.Builder{}
	text.WriteByte('{')
	for _, variable := range reportVariables {
		text.WriteString("\"" + variable.name + "\":" + variable.write(self, true) + ",")
	}
	text.WriteString("\"curl_version\":" + quoteJson("libcurl/"+Version) + "}")
	return text.String()
}

func (self *report) headerJson() string {
	entries, seen := []string{}, map[string]bool{}
	for _, name := range self.names {
		name = strings.ToLower(name)
		if seen[name] {
			continue
		}
		seen[name] = true
		values := []string{}
		for i, other := range self.names {
			if strings.EqualFold(other, name) {
				values = append(values, quoteJson(self.values[i]))
			}
		}
		entries = append(entries, quoteJson(name)+":["+strings.Join(values, ",")+"]")
	}
	return "{" + strings.Join(entries, ",\n") + "\n}"
}
