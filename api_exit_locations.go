//go:build !ios_extension && !sidecar_http

// The country part of the app's provider-locations response. A country choice requires
// one location id with supply. A missing, stale or ambiguous answer opens no window.
package sidecar

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// One country or subregion in the existing locations response.
type modelExitLocation struct {
	LocationId    Id     `json:"location_id"`
	LocationType  string `json:"location_type"`
	CountryCode   string `json:"country_code"`
	ProviderCount int    `json:"provider_count"`
}

// Read through the authenticated operator API, outside the window being opened.
func (self *SidecarApi) modelExitCountry(ctx context.Context, country string) (Id, error) {
	if country == "" || !ModelEgress("auto:"+country).valid() {
		return Id{}, ErrSidecarApiReply
	}
	var result struct {
		Locations []modelExitLocation `json:"locations"`
	}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: "GET /network/provider-locations", operation: "provider_locations",
		method: http.MethodGet, url: self.settings.ApiUrl + "/network/provider-locations", bearer: true,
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
