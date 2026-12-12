// A VM's first boot reads one enrollment key from its cloud's metadata service (D-CORE-26, D-TEAM-40).
// The first-start decision and the enrollment stay with the daemon.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The cloud selected by --cloud-boot.
type cloudBootProvider string

const (
	cloudBootGcp cloudBootProvider = "gcp"
	cloudBootAws cloudBootProvider = "aws"

	cloudBootGceInviteUrl    = "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ur-invite"
	cloudBootGceFlavorHeader = "Metadata-Flavor"
	cloudBootGceFlavor       = "Google"
	cloudBootImdsTokenUrl    = "http://169.254.169.254/latest/api/token"
	cloudBootImdsUserDataUrl = "http://169.254.169.254/latest/user-data"
	cloudBootImdsTtlHeader   = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds"
	cloudBootImdsTokenHeader = "X-Aws-Ec2-Metadata-Token"

	cloudBootInviteBundleVersion = 1
)

var (
	errCloudBootMetadataProvider = errors.New("cloud boot requires gcp or aws")
	errCloudBootMetadataSettings = errors.New("invalid cloud boot metadata settings")
	errCloudBootMetadataRead     = errors.New("could not read cloud boot metadata")
	errCloudBootMetadataResponse = errors.New("invalid cloud boot metadata response")
	errCloudBootMetadataToken    = errors.New("invalid IMDSv2 session token")
	errCloudBootMetadataInvite   = errors.New("cloud boot metadata requires an anchored auth key without pre-approval")
)

// The credential carries the key and the log anchor. The holder is a separate Community routing value.
type cloudBootMetadataInvite struct {
	credential      *sidecar.SidecarEnrollCredential
	holderSidecarId *sidecar.Id
	// A partial write or an uncertain close must never cause a second boot line.
	consoleClaimed atomic.Bool
}

// Bounds on the full exchange and the two values it can return.
type cloudBootMetadataSettings struct {
	Timeout                    time.Duration
	ResponseHeaderMaxByteCount int64
	ImdsTokenTtlSeconds        int
	ImdsTokenMaxByteCount      int
	AuthKey                    sidecar.AuthKeySettings
}

// The key's bound comes from the enrollment format.
func defaultCloudBootMetadataSettings() *cloudBootMetadataSettings {
	return &cloudBootMetadataSettings{
		Timeout:                    5 * time.Second,
		ResponseHeaderMaxByteCount: 16 * 1024,
		ImdsTokenTtlSeconds:        60,
		ImdsTokenMaxByteCount:      4 * 1024,
		AuthKey:                    *sidecar.DefaultAuthKeySettings(),
	}
}

// The metadata origin is fixed. The default transport connects directly, and the client returns redirects
// as responses so no metadata token is forwarded.
func newCloudBootMetadataClient(settings *cloudBootMetadataSettings, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = &http.Transport{
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: settings.ResponseHeaderMaxByteCount,
		}
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Reads and validates a boot invite in memory. The caller erases the credential if it does not use it to enroll.
func readCloudBootMetadataInvite(ctx context.Context, provider cloudBootProvider, settings *cloudBootMetadataSettings, transport http.RoundTripper) (*cloudBootMetadataInvite, error) {
	if provider != cloudBootGcp && provider != cloudBootAws {
		return nil, errCloudBootMetadataProvider
	}
	if _, err := urConnectAuthKey("", ""); err != nil {
		return nil, err
	}
	if settings == nil {
		settings = defaultCloudBootMetadataSettings()
	}
	if settings.Timeout <= 0 || settings.ResponseHeaderMaxByteCount <= 0 || settings.AuthKey.MaxByteCount <= 0 {
		return nil, errCloudBootMetadataSettings
	}

	ctx, cancel := context.WithTimeout(ctx, settings.Timeout)
	defer cancel()
	client := newCloudBootMetadataClient(settings, transport)
	var content []byte
	var err error
	switch provider {
	case cloudBootGcp:
		content, err = readCloudBootMetadata(ctx, client, http.MethodGet, cloudBootGceInviteUrl,
			cloudBootGceFlavorHeader, cloudBootGceFlavor, settings.AuthKey.MaxByteCount)
	case cloudBootAws:
		if settings.ImdsTokenTtlSeconds <= 0 || settings.ImdsTokenMaxByteCount <= 0 {
			return nil, errCloudBootMetadataSettings
		}
		token, tokenErr := readCloudBootMetadata(ctx, client, http.MethodPut, cloudBootImdsTokenUrl,
			cloudBootImdsTtlHeader, strconv.Itoa(settings.ImdsTokenTtlSeconds), settings.ImdsTokenMaxByteCount)
		if tokenErr != nil {
			return nil, tokenErr
		}
		defer clear(token)
		if len(token) == 0 {
			return nil, errCloudBootMetadataToken
		}
		for _, each := range token {
			if each < '!' || '~' < each {
				return nil, errCloudBootMetadataToken
			}
		}
		content, err = readCloudBootMetadata(ctx, client, http.MethodGet, cloudBootImdsUserDataUrl,
			cloudBootImdsTokenHeader, string(token), settings.AuthKey.MaxByteCount)
	}
	if err != nil {
		return nil, err
	}
	defer clear(content)
	invite, err := parseCloudBootMetadataInvite(content, &settings.AuthKey)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		invite.credential.Erase()
		return nil, err
	}
	return invite, nil
}

// The cloud invite uses AuthKeyBundle's version, genesis hash, head, and optional Community holder
// (STORAGE-814 T65 and QD-1580). The enrollment credential keeps the bearer and anchor separately.
func parseCloudBootMetadataInvite(content []byte, settings *sidecar.AuthKeySettings) (*cloudBootMetadataInvite, error) {
	bearer, fragment, found := bytes.Cut(bytes.TrimSpace(content), []byte{'#'})
	if !found || len(fragment) == 0 {
		return nil, errCloudBootMetadataInvite
	}
	encoding := base64.RawURLEncoding.Strict()
	encoded := make([]byte, encoding.DecodedLen(len(fragment)))
	defer clear(encoded)
	count, err := encoding.Decode(encoded, fragment)
	if err != nil || encoding.EncodedLen(count) != len(fragment) {
		return nil, errCloudBootMetadataInvite
	}
	encoded = encoded[:count]

	var seen uint16
	for remaining := encoded; len(remaining) > 0; {
		number, wireType, tagByteCount := protowire.ConsumeTag(remaining)
		// Refuse every occurrence of a delegation field, including one overwritten by a later occurrence.
		switch {
		case tagByteCount < 0:
			return nil, errCloudBootMetadataInvite
		case number == 1 && wireType == protowire.VarintType:
		case (number == 2 || number == 3 || number == 8) && wireType == protowire.BytesType:
		default:
			return nil, errCloudBootMetadataInvite
		}
		value := remaining[tagByteCount:]
		valueByteCount := protowire.ConsumeFieldValue(number, wireType, value)
		field := uint16(1) << number
		if valueByteCount < 0 || seen&field != 0 {
			return nil, errCloudBootMetadataInvite
		}
		switch number {
		case 1:
			version, _ := protowire.ConsumeVarint(value)
			if version != cloudBootInviteBundleVersion {
				return nil, errCloudBootMetadataInvite
			}
		case 3:
			head, _ := protowire.ConsumeBytes(value)
			if !validCloudBootMetadataHeadFields(head) {
				return nil, errCloudBootMetadataInvite
			}
		}
		seen |= field
		remaining = remaining[tagByteCount+valueByteCount:]
	}
	bundle := &protocol.AuthKeyBundle{}
	if err := proto.Unmarshal(encoded, bundle); err != nil || len(bundle.ProtoReflect().GetUnknown()) != 0 {
		return nil, errCloudBootMetadataInvite
	}
	head := bundle.GetHead()
	if bundle.GetVersion() != cloudBootInviteBundleVersion || len(bundle.GetGenesisSha256()) != sha256.Size ||
		head == nil || head.GetVersion() == 0 || len(head.GetChain()) != sha256.Size || len(head.ProtoReflect().GetUnknown()) != 0 {
		return nil, errCloudBootMetadataInvite
	}
	var holderSidecarId *sidecar.Id
	if holder := bundle.GetHolderSidecarId(); len(holder) != 0 {
		id, err := sidecar.IdFromBytes(holder)
		if err != nil || id == (sidecar.Id{}) {
			return nil, errCloudBootMetadataInvite
		}
		holderSidecarId = &id
	}
	authKey, err := sidecar.ParseAuthKey(string(bearer), settings)
	if err != nil {
		return nil, errCloudBootMetadataInvite
	}
	defer authKey.Erase()
	return &cloudBootMetadataInvite{
		credential: &sidecar.SidecarEnrollCredential{
			AuthKey: authKey.Bearer(),
			Anchor: &sidecar.SidecarEnrollAnchor{
				GenesisSha256: bytes.Clone(bundle.GetGenesisSha256()),
				HeadVersion:   head.GetVersion(),
				HeadChain:     bytes.Clone(head.GetChain()),
			},
		},
		holderSidecarId: holderSidecarId,
	}, nil
}

// Checks the pin before protobuf decoding can collapse repeated versions or chains.
func validCloudBootMetadataHeadFields(encoded []byte) bool {
	var seen uint8
	for len(encoded) > 0 {
		number, wireType, tagByteCount := protowire.ConsumeTag(encoded)
		switch {
		case tagByteCount < 0:
			return false
		case number == 1 && wireType == protowire.VarintType:
		case number == 2 && wireType == protowire.BytesType:
		default:
			return false
		}
		valueByteCount := protowire.ConsumeFieldValue(number, wireType, encoded[tagByteCount:])
		field := uint8(1) << number
		if valueByteCount < 0 || seen&field != 0 {
			return false
		}
		seen |= field
		encoded = encoded[tagByteCount+valueByteCount:]
	}
	return seen == (1<<1 | 1<<2)
}

// Reads a bounded response from one of the fixed metadata paths. Errors never retain headers or bodies.
func readCloudBootMetadata(ctx context.Context, client *http.Client, method string, metadataUrl string, header string, value string, maxByteCount int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, metadataUrl, nil)
	if err != nil {
		return nil, errCloudBootMetadataRead
	}
	request.Header.Set(header, value)
	response, err := client.Do(request)
	if err != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, errCloudBootMetadataRead
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || int64(maxByteCount) < response.ContentLength {
		return nil, errCloudBootMetadataResponse
	}
	if metadataUrl == cloudBootGceInviteUrl {
		flavors := response.Header.Values(cloudBootGceFlavorHeader)
		if len(flavors) != 1 || flavors[0] != cloudBootGceFlavor {
			return nil, errCloudBootMetadataResponse
		}
	}
	bounded := &io.LimitedReader{R: response.Body, N: int64(maxByteCount)}
	content, err := io.ReadAll(bounded)
	if err == nil && bounded.N == 0 {
		// A response filling the bound must end there.
		var extra [1]byte
		_, tailErr := io.ReadFull(response.Body, extra[:])
		clear(extra[:])
		if tailErr != io.EOF {
			err = errCloudBootMetadataResponse
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		clear(content)
		return nil, ctxErr
	}
	if err != nil {
		clear(content)
		return nil, errCloudBootMetadataResponse
	}
	return content, nil
}
