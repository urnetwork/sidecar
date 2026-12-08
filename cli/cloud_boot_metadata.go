// A VM's first boot reads one enrollment key from its cloud's metadata service (D-CORE-26, D-TEAM-40).
// The first-start decision and the enrollment stay with the daemon.

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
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
)

var (
	errCloudBootMetadataProvider = errors.New("cloud boot requires gcp or aws")
	errCloudBootMetadataSettings = errors.New("invalid cloud boot metadata settings")
	errCloudBootMetadataRead     = errors.New("could not read cloud boot metadata")
	errCloudBootMetadataResponse = errors.New("invalid cloud boot metadata response")
	errCloudBootMetadataToken    = errors.New("invalid IMDSv2 session token")
	errCloudBootMetadataInvite   = errors.New("cloud boot metadata requires an auth key without pre-approval")
)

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

// Reads and validates an enrollment key in memory. The caller erases the returned key when it is done.
func readCloudBootMetadataInvite(ctx context.Context, provider cloudBootProvider, settings *cloudBootMetadataSettings, transport http.RoundTripper) (*sidecar.AuthKey, error) {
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
	invite, err := sidecar.ParseAuthKey(string(bytes.TrimSpace(content)), &settings.AuthKey)
	if err != nil {
		return nil, errCloudBootMetadataInvite
	}
	if invite.Bundle() != nil {
		invite.Erase()
		return nil, errCloudBootMetadataInvite
	}
	if err := ctx.Err(); err != nil {
		invite.Erase()
		return nil, err
	}
	return invite, nil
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
