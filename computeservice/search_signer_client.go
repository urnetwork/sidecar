// SearchSignerClient: the broker's half of searchsigner's API (DESIGN-COMPUTE §21.5, §14.2, D-SRCH-12; SRCH-M13-07), the
// one link between the two systems §21.5 keeps apart, over mTLS, which only the broker reaches and only in this
// direction (compute-plan-signer-report-path, QD-1377: the broker pulls the reports):
//
//	POST /v1/sign             SearchSignRequest, one admitted ticket with its amount, minute and sealed payee, relayed
//	                          unread; SearchSignResponse, the sealed authorization or the signer's refusal
//	POST /v1/reports          an empty body; SearchSignerReports, the final authorizations not yet answered, by ticket
//	POST /v1/reports/answers  SearchSignerAnswers, the broker's answer to each by ticket; an empty answer
//	POST /v1/day              SearchSignerDayRequest; SearchSignerDay, a UTC day's totals with no network, for the
//	                          day's reconciliation (SRCH-M13-09)
//  POST /v1/operator-stop    SearchSignerOperatorStop, the revision alone, and SearchSignerOperatorAnswer (QD-2147)
//
// The paths are this plan's (proposed): SRCH-M13-03 and SRCH-M13-04 serve them on the signer. Every body is
// deterministic protobuf (QD-1246). A status but 200, a body past SignerAnswerMaxByteCount or one that does not parse
// is ErrSearchSignerCall naming the path and status alone, never a byte of the body, and the admission answers capacity.
//
// The client's credentials are the block's vault file compute-searchsigner-client.yml (server/computehost's
// HostSearchSignerClientFileName), read through ComputeEngineDeps.SecretFile: a YAML mapping of urls (the https base url
// of each of the signer's hosts, or url for one alone), certificate and key (the broker's client certificate and its
// private key, PEM) and ca (the certificates the signer's own chains to, PEM), the connection TLS 1.3 alone. No hostname
// is written here: the urls are the vault's.
// The hosts must share one database, with the caps and stops, and one Redis, with the tickets; then any of them answers
// for all. With a Redis each, one ticket could be signed twice for two payees (xops' COMPUTE-OPERATIONS.md, "The search
// signer's hosts"). So a call that doesn't reach one, or that one answers with a server's error, goes to the next
// within the call's one bound, and the host that answered is asked first from then on. A sign asked twice re-signs to
// the same bytes, so nothing is authorized twice by it.
// A block whose file does not read holds no client, and every search answers capacity. A test's fake stands in
// (computeservice's search fixture).
//
// Safe for concurrent use.

package computeservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The signer's routes, from its base url: identifiers of the format.
const (
	SearchSignerSignPath         = "/v1/sign"
	SearchSignerReportsPath      = "/v1/reports"
	SearchSignerAnswersPath      = "/v1/reports/answers"
	SearchSignerDayPath          = "/v1/day"
	SearchSignerOperatorStopPath = "/v1/operator-stop"
)

// The block's vault file the client reads (server/computehost's HostSearchSignerClientFileName), and the kind its
// private key is handed to the privacy harness under.
const (
	ComputeSearchSignerClientFileName  = "compute-searchsigner-client.yml"
	computeSearchSignerClientSecretKey = "searchsigner_client_key"
)

// A call the signer did not answer as its API does: unreachable, another status, a body that does not read.
var ErrSearchSignerCall = errors.New("searchsigner did not answer")

// searchsigner's API, which the broker alone calls. Safe for concurrent use.
type SearchSignerClient interface {
	// One admitted ticket: the sealed authorization, or the signer's refusal in the answer.
	Sign(ctx context.Context, request *protocol.SearchSignRequest) (*protocol.SearchSignResponse, error)
	// The final authorizations the signer holds unanswered.
	Reports(ctx context.Context) (*protocol.SearchSignerReports, error)
	// The broker's answers to reports, by ticket.
	Answer(ctx context.Context, answers *protocol.SearchSignerAnswers) error
	// A UTC day's totals, with no network.
	Day(ctx context.Context, request *protocol.SearchSignerDayRequest) (*protocol.SearchSignerDay, error)
}

// The client's vault file.
type searchSignerClientFile struct {
	Url         string   `yaml:"url"`
	Urls        []string `yaml:"urls"`
	Certificate string   `yaml:"certificate"`
	Key         string   `yaml:"key"`
	Ca          string   `yaml:"ca"`
}

// The client over HTTPS.
type httpSearchSignerClient struct {
	baseUrls []*url.URL
	client   *http.Client
	settings *ComputeSearchSettings

	stateLock sync.Mutex
	// the index in baseUrls of the host that answered last, asked first
	first int
}

// A client of the signer at baseUrl, an https url, through client, whose transport holds the broker's mTLS
// credentials.
func NewSearchSignerHttpClient(baseUrl string, client *http.Client, settings *ComputeSearchSettings) (SearchSignerClient, error) {
	return NewSearchSignerHostsHttpClient([]string{baseUrl}, client, settings)
}

// As NewSearchSignerHttpClient, of the signer at each of baseUrls, one a host (see the file header).
func NewSearchSignerHostsHttpClient(baseUrls []string, client *http.Client, settings *ComputeSearchSettings) (SearchSignerClient, error) {
	if settings == nil {
		settings = DefaultComputeSearchSettings()
	}
	if len(baseUrls) == 0 {
		return nil, errors.New("searchsigner's client names no url")
	}
	parsedUrls := []*url.URL{}
	for _, baseUrl := range baseUrls {
		parsed, err := url.Parse(baseUrl)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("searchsigner's url is no https base url")
		}
		parsedUrls = append(parsedUrls, parsed)
	}
	if client == nil {
		return nil, errors.New("searchsigner's client holds no transport")
	}
	return &httpSearchSignerClient{baseUrls: parsedUrls, client: sidecar.HttpClientWithoutRedirects(client), settings: settings}, nil
}

// The client the block's vault file describes, through secretFile. An error naming the file alone where it does not
// read, past its bound, or holds no url, key pair or ca.
func newSearchSignerClientFromSecretFile(secretFile func(name string) ([]byte, error), settings *ComputeSearchSettings) (SearchSignerClient, error) {
	if secretFile == nil {
		return nil, errors.New("this compute block reads no secret files")
	}
	data, err := secretFile(ComputeSearchSignerClientFileName)
	if err != nil {
		return nil, fmt.Errorf("%s does not read", ComputeSearchSignerClientFileName)
	}
	if settings.SignerClientFileMaxByteCount < len(data) {
		return nil, fmt.Errorf("%s is longer than %d bytes", ComputeSearchSignerClientFileName, settings.SignerClientFileMaxByteCount)
	}
	file := &searchSignerClientFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		// never the error's text, which may quote the file
		return nil, fmt.Errorf("%s is not the client's mapping", ComputeSearchSignerClientFileName)
	}
	testHookSecret(computeSearchSignerClientSecretKey, []byte(file.Key))
	certificate, err := tls.X509KeyPair([]byte(file.Certificate), []byte(file.Key))
	if err != nil {
		return nil, fmt.Errorf("%s holds no client certificate and key", ComputeSearchSignerClientFileName)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(file.Ca)) {
		return nil, fmt.Errorf("%s holds no ca", ComputeSearchSignerClientFileName)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{certificate},
			RootCAs:      roots,
			MinVersion:   tls.VersionTLS13,
		},
		ForceAttemptHTTP2: true,
	}
	urls := file.Urls
	if file.Url != "" {
		if 0 < len(urls) {
			return nil, fmt.Errorf("%s holds both url and urls", ComputeSearchSignerClientFileName)
		}
		urls = []string{file.Url}
	}
	return NewSearchSignerHostsHttpClient(urls, &http.Client{Transport: transport}, settings)
}

// POSTs body to path at the host that answered last, then at each other while one doesn't serve, and answers the
// reply's body, within the settings' bounds.
func (self *httpSearchSignerClient) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.SignerTimeout)
	defer cancel()
	first := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.first
	}()
	var err error
	for i := range self.baseUrls {
		index := (first + i) % len(self.baseUrls)
		// a host that hangs leaves the others their share of the bound, which is a context's and so in real time
		hostCtx, hostCancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			hostCtx, hostCancel = context.WithTimeout(ctx, deadline.Sub(sidecar.RealClock{}.Now())/time.Duration(len(self.baseUrls)-i))
		}
		data, down, hostErr := self.postHost(hostCtx, self.baseUrls[index], path, body)
		hostCancel()
		if hostErr == nil {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.first = index
			}()
			return data, nil
		}
		err = hostErr
		if !down || ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

// POSTs body to path at one host; down where it doesn't serve, so another host may: unreachable, a server's error, or an
// answer that did not arrive.
func (self *httpSearchSignerClient) postHost(ctx context.Context, baseUrl *url.URL, path string, body []byte) (data []byte, down bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseUrl.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, fmt.Errorf("%w: %s", ErrSearchSignerCall, path)
	}
	request.Header.Set("Content-Type", computeContentTypeProtobuf)
	response, err := self.client.Do(request)
	if err != nil {
		return nil, true, fmt.Errorf("%w: %s unreachable", ErrSearchSignerCall, path)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, http.StatusInternalServerError <= response.StatusCode, fmt.Errorf("%w: %s answered %s", ErrSearchSignerCall, path, strconv.Itoa(response.StatusCode))
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, self.settings.SignerAnswerMaxByteCount+1))
	if err != nil {
		return nil, true, fmt.Errorf("%w: %s's answer did not arrive", ErrSearchSignerCall, path)
	}
	if self.settings.SignerAnswerMaxByteCount < int64(len(data)) {
		return nil, false, fmt.Errorf("%w: %s's answer passes its bound", ErrSearchSignerCall, path)
	}
	return data, false, nil
}

// POSTs message to path and reads the reply into reply, nil for an empty one.
func (self *httpSearchSignerClient) call(ctx context.Context, path string, message proto.Message, reply proto.Message) error {
	body := []byte{}
	if message != nil {
		var err error
		if body, err = (proto.MarshalOptions{Deterministic: true}).Marshal(message); err != nil {
			return fmt.Errorf("%w: %s's request does not encode", ErrSearchSignerCall, path)
		}
	}
	data, err := self.post(ctx, path, body)
	if err != nil {
		return err
	}
	if reply == nil {
		return nil
	}
	if err := proto.Unmarshal(data, reply); err != nil {
		return fmt.Errorf("%w: %s's answer does not parse", ErrSearchSignerCall, path)
	}
	if answer, ok := reply.(*protocol.SearchSignerOperatorAnswer); ok {
		// Reject contradictory duplicate revisions and watcher reports.
		canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(answer)
		if err != nil || len(answer.ProtoReflect().GetUnknown()) != 0 || !bytes.Equal(data, canonical) {
			return ErrSearchSignerCall
		}
	}
	return nil
}

// See SearchSignerClient.
func (self *httpSearchSignerClient) Sign(ctx context.Context, request *protocol.SearchSignRequest) (*protocol.SearchSignResponse, error) {
	response := &protocol.SearchSignResponse{}
	if err := self.call(ctx, SearchSignerSignPath, request, response); err != nil {
		return nil, err
	}
	return response, nil
}

// See SearchSignerClient.
func (self *httpSearchSignerClient) Reports(ctx context.Context) (*protocol.SearchSignerReports, error) {
	reports := &protocol.SearchSignerReports{}
	if err := self.call(ctx, SearchSignerReportsPath, nil, reports); err != nil {
		return nil, err
	}
	return reports, nil
}

// See SearchSignerClient.
func (self *httpSearchSignerClient) Answer(ctx context.Context, answers *protocol.SearchSignerAnswers) error {
	return self.call(ctx, SearchSignerAnswersPath, answers, nil)
}

// See SearchSignerClient.
func (self *httpSearchSignerClient) Day(ctx context.Context, request *protocol.SearchSignerDayRequest) (*protocol.SearchSignerDay, error) {
	day := &protocol.SearchSignerDay{}
	if err := self.call(ctx, SearchSignerDayPath, request, day); err != nil {
		return nil, err
	}
	return day, nil
}

// The broker's control channel over the same authenticated transport, separate from search reports.
type SearchSignerOperatorClient interface {
	OperatorStop(ctx context.Context, revision int64) (*protocol.SearchSignerOperatorAnswer, error)
}

// Synchronize one primary revision. A missing or stale reply cannot satisfy it.
func (self *httpSearchSignerClient) OperatorStop(ctx context.Context, revision int64) (*protocol.SearchSignerOperatorAnswer, error) {
	if revision < 0 {
		return nil, ErrSearchSignerCall
	}
	answer := &protocol.SearchSignerOperatorAnswer{}
	if err := self.call(ctx, SearchSignerOperatorStopPath, &protocol.SearchSignerOperatorStop{Revision: &revision}, answer); err != nil {
		return nil, err
	}
	if answer.Revision == nil || answer.GetRevision() < 0 {
		return nil, ErrSearchSignerCall
	}
	if answer.GetRevision() != revision {
		// A stale response can still report an independent incident.
		return answer, ErrSearchSignerCall
	}
	return answer, nil
}
