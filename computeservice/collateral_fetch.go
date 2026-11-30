// The collateral cache's vendor fetch (DESIGN-COMPUTE §5.7; ATTEST-M14-04): one request for one item, built by the root's
// format (sidecar.AttestCollateralRef.VendorRequest) from the vendor urls the settings name, so the cache asks the very
// url a device's own fetch asks. It is a fresh request: no Origin, which Intel's service answers with an empty body,
// no cookie, no credential and nothing of the requester's, no header the requester sent and no address. Its answer is
// read whole within the item's bound, with the one header the item's kind keeps, its issuer chain, and nothing else
// of the vendor's.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/urnetwork/sidecar"
)

// The header a browser's page sends and Intel's service answers an empty body to (§5.7).
const computeCollateralOriginHeader = "Origin"

// ref's item from its vendor: what to store, the vendor's status, and an error for any answer but a whole 200 within the
// bounds. The error names no item's parameters.
func (self *computeCollateralCache) fetch(ctx context.Context, ref *sidecar.AttestCollateralRef) (*computeCollateralStored, int, error) {
	settings := self.settings.attest()
	request, err := ref.VendorRequest(settings)
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.VendorFetchTimeout)
	defer cancel()
	request = request.WithContext(ctx)
	// built fresh, so it holds none; said here so no later change of the request adds one
	request.Header.Del(computeCollateralOriginHeader)
	response, err := self.client.Do(request)
	if err != nil {
		return nil, 0, errors.New("the vendor did not answer")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, fmt.Errorf("the vendor answered %d", response.StatusCode)
	}
	maxByteCount := settings.CollateralItemMaxByteCount
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil {
		return nil, response.StatusCode, errors.New("the vendor's answer was cut")
	}
	if maxByteCount < len(body) {
		return nil, response.StatusCode, fmt.Errorf("the vendor's answer is past %d bytes", maxByteCount)
	}
	stored := &computeCollateralStored{Body: body}
	if name := ref.ChainHeader(); name != "" {
		values := response.Header.Values(name)
		if len(values) != 1 || settings.CollateralHeaderMaxByteCount < len(values[0]) {
			return nil, response.StatusCode, errors.New("the vendor's answer holds not one issuer chain within its bound")
		}
		stored.Header = map[string]string{name: values[0]}
	}
	return stored, response.StatusCode, nil
}
