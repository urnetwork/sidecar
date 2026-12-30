package curl

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The options of curl 8.14.1, by their long names, without those of a build for curl's own tests.
var realNames = strings.Fields(`
	abstract-unix-socket alpn alt-svc anyauth append aws-sigv4 basic buffer ca-native cacert capath cert cert-status
	cert-type ciphers clobber compressed compressed-ssh config connect-timeout connect-to continue-at cookie cookie-jar
	create-dirs create-file-mode crlf crlfile curves data data-ascii data-binary data-raw data-urlencode delegation digest
	disable disable-eprt disable-epsv disallow-username-in-url dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers
	doh-cert-status doh-insecure doh-url dump-ca-embed dump-header ech egd-file engine eprt epsv etag-compare etag-save
	expect100-timeout fail fail-early fail-with-body false-start form form-escape form-string ftp-account
	ftp-alternative-to-user ftp-create-dirs ftp-method ftp-pasv ftp-port ftp-pret ftp-skip-pasv-ip ftp-ssl ftp-ssl-ccc
	ftp-ssl-ccc-mode ftp-ssl-control ftp-ssl-reqd get globoff happy-eyeballs-timeout-ms haproxy-clientip haproxy-protocol
	head header help hostpubmd5 hostpubsha256 hsts http0.9 http1.0 http1.1 http2 http2-prior-knowledge http3 http3-only
	ignore-content-length include insecure interface ip-tos ipfs-gateway ipv4 ipv6 json junk-session-cookies keepalive
	keepalive-cnt keepalive-time key key-type krb krb4 libcurl limit-rate list-only local-port location location-trusted
	login-options mail-auth mail-from mail-rcpt mail-rcpt-allowfails manual max-filesize max-redirs max-time metalink
	mptcp negotiate netrc netrc-file netrc-optional next noproxy npn ntlm ntlm-wb oauth2-bearer output output-dir parallel
	parallel-immediate parallel-max pass path-as-is pinnedpubkey post301 post302 post303 preproxy progress-bar
	progress-meter proto proto-default proto-redir proxy proxy-anyauth proxy-basic proxy-ca-native proxy-cacert
	proxy-capath proxy-cert proxy-cert-type proxy-ciphers proxy-crlfile proxy-digest proxy-header proxy-http2
	proxy-insecure proxy-key proxy-key-type proxy-negotiate proxy-ntlm proxy-pass proxy-pinnedpubkey proxy-service-name
	proxy-ssl-allow-beast proxy-ssl-auto-client-cert proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser
	proxy-tlsv1 proxy-user proxy1.0 proxytunnel pubkey quote random-file range rate raw referer remote-header-name
	remote-name remote-name-all remote-time remove-on-error request request-target resolve retry retry-all-errors
	retry-connrefused retry-delay retry-max-time sasl-authzid sasl-ir service-name sessionid show-error show-headers
	sigalgs silent skip-existing socks4 socks4a socks5 socks5-basic socks5-gssapi socks5-gssapi-nec socks5-gssapi-service
	socks5-hostname speed-limit speed-time ssl ssl-allow-beast ssl-auto-client-cert ssl-no-revoke ssl-reqd
	ssl-revoke-best-effort ssl-sessions sslv2 sslv3 stderr styled-output suppress-connect-headers tcp-fastopen tcp-nodelay
	telnet-option tftp-blksize tftp-no-options time-cond tls-earlydata tls-max tls13-ciphers tlsauthtype tlspassword
	tlsuser tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace trace-ascii trace-config trace-ids trace-time
	unix-socket upload-file upload-flags url url-query use-ascii user user-agent variable verbose version vlan-priority
	write-out xattr
`)

// Every option of curl works, is taken without effect or is refused with a reason, and there is none that curl hasn't.
func TestEveryOptionOfCurlIsKnown(t *testing.T) {
	names := slices.Sorted(maps.Keys(options()))
	for _, name := range realNames {
		if !slices.Contains(names, name) {
			t.Errorf("--%s isn't known", name)
		}
	}
	for _, name := range names {
		if !slices.Contains(realNames, name) {
			t.Errorf("--%s is none of curl's", name)
		}
	}
}

// Every option that is shown is there, and every one that is there says something of itself.
func TestHelpNamesOptionsThatWork(t *testing.T) {
	for _, line := range helpLines {
		name := line.names[strings.LastIndex(line.names, "--")+2:]
		made := options()[name]
		if made == nil || made.refusal != "" || made.isIdle || made.isOld {
			t.Errorf("the help shows --%s, which does nothing here", name)
			continue
		}
		if letter := strings.TrimSpace(line.names[:4]); (made.letter != 0) != (letter != "") || letter != "" && letter != "-"+string(made.letter)+"," {
			t.Errorf("--%s has the letter %q, and the help %q", name, made.letter, letter)
		}
		if hasValue := made.value == valueText || made.value == valueFile; hasValue != (line.value != "") {
			t.Errorf("--%s takes a value: %t, and the help says %q", name, hasValue, line.value)
		}
	}
	for name := range options() {
		if text := helpText(name); !strings.Contains(text, "--"+name) && !strings.Contains(text, "--") || strings.Count(text, "\n") != 1 {
			t.Errorf("--help %s: %q", name, text)
		}
	}
}
