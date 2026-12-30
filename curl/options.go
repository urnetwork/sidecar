package curl

import (
	"strings"
	"sync"
)

// What follows an option.
type valueKind int

const (
	// Nothing, and there is no --no- form.
	valueNone valueKind = iota
	// Nothing, and --no- takes it back.
	valueSwitch
	valueText
	// The name of a file, whose look like an option is warned of.
	valueFile
)

// One option of curl.
type option struct {
	name string
	// 0 for none.
	letter byte
	value  valueKind
	// Why it isn't here and what to do instead, "" for one that is taken.
	refusal string
	// It is taken, and changes nothing here.
	isIdle bool
	// Curl has no use for it any more, and says so.
	isOld bool
}

// Why whole kinds of options aren't here, each with what works instead.
const (
	refusalProxy       = "there is no proxy to choose here: the network's exit is the way out. Leave it out"
	refusalInsecure    = "certificates are always checked here, and a good one needs no option. Leave it out"
	refusalResolve     = "the network's exit looks names up itself. Put the address in the URL and the name in -H 'Host: name'"
	refusalInterface   = "the network's exit is the way out, not an interface of this device. Leave it out"
	refusalCertificate = "client certificates aren't here. If the server takes a token or a password, use --oauth2-bearer or -u name:password"
	refusalRoots       = "certificates are checked against the usual roots only. Leave it out"
	refusalSocket      = "there are no sockets of this device here, only http:// and https:// addresses"
	refusalLogin       = "only Basic and bearer sign-in are here: -u name:password or --oauth2-bearer token"
	refusalNetrc       = "no .netrc is read here. Use -u name:password"
	refusalProtocol    = "only http:// and https:// are here. Leave it out"
	refusalTrace       = "traces aren't here. -v shows the headers of both sides"
	refusalSecret      = "ur bash keeps no such cache between calls. Leave it out"
)

// Every option of curl 8.14.1 by its long name.
var options = sync.OnceValue(func() map[string]*option {
	nameOptions := map[string]*option{}
	add := func(value valueKind, change func(*option), names string) {
		for _, word := range strings.Fields(names) {
			name, letter, _ := strings.Cut(word, "=")
			made := &option{name: name, value: value}
			if letter != "" {
				made.letter = letter[0]
			}
			if change != nil {
				change(made)
			}
			nameOptions[name] = made
		}
	}
	idle := func(made *option) { made.isIdle = true }
	old := func(made *option) { made.isOld = true }
	refuse := func(refusal string) func(*option) {
		return func(made *option) { made.refusal = refusal }
	}

	add(valueNone, nil, "http1.0=0 next=: tlsv1.2 tlsv1.3")
	add(valueSwitch, nil, `basic clobber compressed create-dirs disallow-username-in-url fail=f fail-early
		fail-with-body form-escape get=G globoff=g head=I ignore-content-length include show-headers=i junk-session-cookies=j
		location=L location-trusted manual=M parallel=Z path-as-is post301 post302 post303 raw remote-header-name=J
		remote-name=O remote-name-all remote-time=R remove-on-error retry-all-errors retry-connrefused show-error=S silent=s
		skip-existing verbose=v version=V`)
	add(valueText, nil, `connect-timeout continue-at=C cookie=b cookie-jar=c data=d data-ascii data-binary data-raw
		data-urlencode form=F form-string header=H help=h json max-filesize max-redirs max-time=m oauth2-bearer output-dir
		parallel-max proto proto-default proto-redir range=r rate referer=e request=X request-target retry retry-delay
		retry-max-time time-cond=z tls-max url url-query user=u user-agent=A write-out=w`)
	add(valueFile, nil, "config=K dump-header=D etag-compare etag-save output=o stderr upload-file=T")

	add(valueNone, idle, "http1.1 http2 http3 ipv4=4 ipv6=6 tlsv1=1 tlsv1.0 tlsv1.1")
	add(valueSwitch, idle, `alpn buffer=N ca-native disable=q false-start http0.9 keepalive mptcp parallel-immediate
		progress-bar=# progress-meter sessionid ssl ssl-allow-beast ssl-no-revoke ssl-reqd ssl-revoke-best-effort
		styled-output suppress-connect-headers tcp-fastopen tcp-nodelay tls-earlydata tr-encoding trace-ids trace-time use-ascii=B`)
	add(valueText, idle, `ciphers curves expect100-timeout happy-eyeballs-timeout-ms ip-tos keepalive-cnt keepalive-time
		limit-rate noproxy sigalgs speed-limit=Y speed-time=y tls13-ciphers trace-config vlan-priority`)

	add(valueSwitch, old, "metalink npn ntlm-wb")
	add(valueNone, old, "sslv2=2 sslv3=3")
	add(valueText, old, "egd-file")
	add(valueFile, old, "random-file")

	add(valueSwitch, refuse(refusalInsecure), "insecure=k")
	add(valueSwitch, refuse(refusalProxy), `haproxy-protocol proxy-anyauth proxy-basic proxy-ca-native proxy-digest proxy-http2
		proxy-insecure proxy-negotiate proxy-ntlm proxy-ssl-allow-beast proxy-ssl-auto-client-cert proxytunnel=p socks5-basic
		socks5-gssapi socks5-gssapi-nec`)
	add(valueNone, refuse(refusalProxy), "proxy-tlsv1")
	add(valueText, refuse(refusalProxy), `haproxy-clientip preproxy proxy=x proxy-cert-type proxy-ciphers proxy-header
		proxy-key-type proxy-pass proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype
		proxy-tlspassword proxy-tlsuser proxy-user=U proxy1.0 socks4 socks4a socks5 socks5-gssapi-service socks5-hostname`)
	add(valueFile, refuse(refusalProxy), "proxy-cacert proxy-capath proxy-cert proxy-crlfile proxy-key")
	add(valueText, refuse(refusalResolve), "connect-to dns-servers doh-url resolve")
	add(valueSwitch, refuse(refusalResolve), "doh-cert-status doh-insecure")
	add(valueText, refuse(refusalInterface), "dns-interface dns-ipv4-addr dns-ipv6-addr interface local-port")
	add(valueText, refuse(refusalCertificate), "cert-type engine key-type pass tlsauthtype tlspassword tlsuser")
	add(valueFile, refuse(refusalCertificate), "cert=E key")
	add(valueSwitch, refuse(refusalCertificate), "ssl-auto-client-cert")
	add(valueFile, refuse(refusalRoots), "cacert capath crlfile")
	add(valueText, refuse(refusalRoots), "ech pinnedpubkey")
	add(valueSwitch, refuse(refusalRoots), "cert-status")
	add(valueNone, refuse(refusalRoots), "dump-ca-embed")
	add(valueFile, refuse(refusalSocket), "abstract-unix-socket unix-socket")
	add(valueSwitch, refuse(refusalLogin), "digest negotiate ntlm sasl-ir")
	add(valueNone, refuse(refusalLogin), "anyauth")
	add(valueText, refuse(refusalLogin), "aws-sigv4 delegation krb krb4 login-options sasl-authzid service-name")
	add(valueSwitch, refuse(refusalNetrc), "netrc=n netrc-optional")
	add(valueFile, refuse(refusalNetrc), "netrc-file")
	add(valueNone, refuse("HTTP/1.1 is what is spoken here. Leave it out"), "http2-prior-knowledge http3-only")
	add(valueText, refuse(refusalSecret), "alt-svc hsts")
	add(valueFile, refuse(refusalSecret), "ssl-sessions")
	add(valueFile, refuse(refusalTrace), "trace trace-ascii")
	add(valueText, refuse("there is no C library behind this curl. Leave it out"), "libcurl")
	add(valueSwitch, refuse("files here keep no extended attributes. -w '%{url_effective}' prints the address"), "xattr")
	add(valueText, refuse("files here get their usual mode. Use chmod after it"), "create-file-mode")
	add(valueText, refuse("the shell's own variables do this: name=value before curl, and \"$name\" in its words"), "variable")
	add(valueSwitch, refuse("sed 's/$/\\r/' file | curl -T - does this: it ends lines with CR LF"), "crlf")
	add(valueText, refuse(refusalProtocol), `ftp-account ftp-alternative-to-user ftp-method ftp-port=P ftp-ssl-ccc-mode
		hostpubmd5 hostpubsha256 ipfs-gateway mail-auth mail-from mail-rcpt pubkey quote=Q telnet-option=t tftp-blksize
		upload-flags`)
	add(valueSwitch, refuse(refusalProtocol), `append=a compressed-ssh disable-eprt disable-epsv eprt epsv ftp-create-dirs
		ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl ftp-ssl-ccc ftp-ssl-control ftp-ssl-reqd list-only=l mail-rcpt-allowfails
		tftp-no-options`)
	return nameOptions
})

var letterOptions = sync.OnceValue(func() map[byte]*option {
	letters := map[byte]*option{}
	for _, made := range options() {
		if made.letter != 0 {
			letters[made.letter] = made
		}
	}
	return letters
})

// The option's name that is nearest to one there is none of, "" where none is near.
func nearestOption(word string) string {
	best, bestDistance := "", 1+len(word)/3
	for name, made := range options() {
		if made.isOld {
			continue
		}
		distance := editDistance(word, name)
		if strings.HasPrefix(name, word) && 3 <= len(word) {
			distance = min(distance, 1)
		}
		if distance < bestDistance || distance == bestDistance && best != "" && name < best {
			best, bestDistance = name, distance
		}
	}
	return best
}

// How many letters have to be put in, taken out, changed or swapped with the next to make one word of another.
func editDistance(from string, to string) int {
	rows := make([][]int, len(from)+1)
	for i := range rows {
		rows[i] = make([]int, len(to)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(from); i++ {
		for j := 1; j <= len(to); j++ {
			change := 1
			if from[i-1] == to[j-1] {
				change = 0
			}
			rows[i][j] = min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+change)
			if 1 < i && 1 < j && from[i-1] == to[j-2] && from[i-2] == to[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(from)][len(to)]
}
