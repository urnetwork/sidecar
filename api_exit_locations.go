//go:build !ios_extension && !sidecar_http

// How an egress window finds its exit: find-providers2 for the exits a link may leave by, and the country part of the
// app's provider-locations response. A country choice requires one location id with supply. A missing, stale or
// ambiguous answer opens no window.
//
// Both are asked without the sidecar's token. DESIGN §7.4 keeps every provider route off a strict_exp token's
// allowlist, so api answers one that carries it 403; both routes are Public and answer a caller that names nobody.
// The answer is then the one anyone gets, without what api tailors to a caller's plan.
package sidecar

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/urnetwork/connect"
)

// One country or subregion in the existing locations response.
type modelExitLocation struct {
	LocationId    Id     `json:"location_id"`
	LocationType  string `json:"location_type"`
	CountryCode   string `json:"country_code"`
	ProviderCount int    `json:"provider_count"`
}

// The exits api offers for args, asked as nobody (the file header).
func (self *SidecarApi) findEgressProviders(ctx context.Context, args *connect.FindProviders2Args) (*connect.FindProviders2Result, error) {
	result := &connect.FindProviders2Result{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: "POST /network/find-providers2", operation: "find_providers2",
		method: http.MethodPost, url: self.settings.ApiUrl + "/network/find-providers2",
	}, args, result)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Read through the operator API, asked as nobody (the file header), outside the window being opened.
func (self *SidecarApi) modelExitCountry(ctx context.Context, country string) (Id, error) {
	if country == "" || !ModelEgress("auto:"+country).valid() {
		return Id{}, ErrSidecarApiReply
	}
	var result struct {
		Locations []modelExitLocation `json:"locations"`
	}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: "GET /network/provider-locations", operation: "provider_locations",
		method: http.MethodGet, url: self.settings.ApiUrl + "/network/provider-locations",
	}, nil, &result)
	if err != nil {
		return Id{}, err
	}
	var locationId Id
	for _, location := range result.Locations {
		if location.LocationType != "country" || !strings.EqualFold(location.CountryCode, country) {
			continue
		}
		if locationId != (Id{}) || location.LocationId == (Id{}) || location.ProviderCount <= 0 {
			return Id{}, ErrSidecarApiReply
		}
		locationId = location.LocationId
	}
	if locationId == (Id{}) {
		return Id{}, fmt.Errorf("%w: no country exit", ErrServiceEgressUnavailable)
	}
	return locationId, nil
}
