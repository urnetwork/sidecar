//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// D-TEE-11, CL5. Only the explicit regional read may time a connection.
// It neither registers a plan nor contacts a broker or a daemon.
package sidecar

import (
	"context"
	"crypto/tls"
	"math"
	"net"
	"slices"
	"strings"
	"time"
)

// A display-only row after choosing a cloud. No account, consent,
// credential or identifier reusable by Create accompanies it.
type CloudRegionOffer struct {
	Region          string       `json:"region"`
	HourNanoUsd     uint64       `json:"hour_nano_usd"`
	RoundTripMicros int64        `json:"round_trip_micros"`
	Label           ComputeLabel `json:"label"`
	Holder          string       `json:"holder"`
	Disclosure      string       `json:"disclosure"`
	Preferred       bool         `json:"preferred"`
}

// Only a release's regional EC2 service for an offered enclave may
// receive a connection. The GCP adapter has neither a regional endpoint
// nor its exact live catalog SKU binding yet. A global API is ineligible.
func cloudRegionHost(settings *CloudSettings, plan CloudPlan) string {
	if settings == nil || plan.Cloud != CloudAws || !cloudAwsKindIsEnclave(plan.Kind) ||
		plan.Region != "us-east-2" && plan.Region != "eu-west-1" {
		return ""
	}
	config, err := newCloudAwsConfig(settings)
	if err != nil || config.SevSnpFeePercent <= 0 || plan.Price == nil ||
		plan.Price.Source != CloudPriceSourceTable || plan.Price.TableDate == "" ||
		plan.Price.VmNanoUsdPerHour <= 0 || plan.Price.DiskNanoUsdPerHour <= 0 ||
		!slices.Contains(config.offer.KindRegions[plan.Kind], plan.Region) ||
		config.offer.ShapeMachineTypes[plan.Shape] != plan.MachineType ||
		CloudEnclaveMachine(plan.Cloud, plan.MachineType) != "sev-snp" {
		return ""
	}
	machine := config.PriceTable.VmNanoUsdPerHour[plan.Region][plan.MachineType]
	disk := config.PriceTable.DiskGibNanoUsdPerHour[plan.Region]
	if disk <= 0 || plan.DataDiskGiB <= 0 || plan.DataDiskGiB > math.MaxInt64/disk ||
		machine <= 0 || machine > math.MaxInt64/config.SevSnpFeePercent ||
		machine > math.MaxInt64-machine*config.SevSnpFeePercent/100 {
		return ""
	}
	price, err := cloudAwsPlanPrice(config, &plan)
	if err != nil || price == nil || *price != *plan.Price {
		return ""
	}
	endpoint := config.offer.EndpointUrls[cloudAwsServiceEc2]
	if endpoint != "https://ec2.{region}.amazonaws.com" {
		return ""
	}
	return strings.Replace(strings.TrimPrefix(endpoint, "https://"), "{region}", plan.Region, 1)
}

// Time the TCP dial with the wizard's clock. Resolution and certificate
// verification must not inflate the duration used to rank a region.
func (self *CloudWizard) cloudRegionDial(ctx context.Context, endpoint string,
	dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, time.Duration, error) {
	start := self.args.Now()
	connection, err := dial(ctx, "tcp", endpoint)
	if err != nil {
		return nil, 0, err
	}
	return connection, self.args.Now().Sub(start), nil
}

// Count only the TCP handshake to one resolved address. The normal
// certificate check on that exact connection has to succeed before a
// time can be used. No request, TLS client key or identity is sent.
func (self *CloudWizard) cloudRegionConnect(ctx context.Context, host string) time.Duration {
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return 0
	}
	for _, address := range addresses {
		if !address.IsGlobalUnicast() || address.IsPrivate() || ctx.Err() != nil {
			continue
		}
		dialer := &net.Dialer{}
		endpoint := net.JoinHostPort(address.String(), "443")
		connection, elapsed, err := self.cloudRegionDial(ctx, endpoint, dialer.DialContext)
		if err != nil {
			continue
		}
		defer connection.Close()
		client := tls.Client(connection, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := client.HandshakeContext(ctx); err != nil || ctx.Err() != nil {
			return 0
		}
		return elapsed
	}
	return 0
}

// Called by the native app for one requested read, never by Clouds,
// Plan, a host in remote mode or a new connection to an account.
func (self *CloudWizard) Regions(ctx context.Context, question CloudPlanArgs) ([]CloudRegionOffer, error) {
	scope := self.regionScope(question)
	if scope == nil {
		return nil, ErrCloudEnclaveEvidence
	}
	connect := self.cloudRegionConnect
	if self.settings.regionConnect != nil {
		connect = self.settings.regionConnect
	}
	return self.regionOffers(ctx, question, scope.label, func() bool {
		return scope.matches(self.regionScope(question))
	}, connect)
}

// A public CL3 list-price comparison has no connected account. Its rows
// can never qualify for the connected-account comparison in T3. Require
// a complete eligible regional set before suggesting any region.
func (self *CloudWizard) regionOffers(ctx context.Context, question CloudPlanArgs, label ComputeLabel, current func() bool,
	connect func(context.Context, string) time.Duration) ([]CloudRegionOffer, error) {
	if self == nil || self.settings == nil || question.Cloud != CloudAws || question.Region != "" ||
		!cloudAwsKindIsEnclave(question.Kind) || current == nil || !current() || connect == nil ||
		self.settings.RegionReadTimeout <= 0 || self.settings.PreferredRegionRoundTrip <= 0 {
		return nil, ErrCloudEnclaveEvidence
	}
	offer := self.settings.Clouds[question.Cloud]
	if offer == nil || len(offer.KindRegions[question.Kind]) == 0 {
		return nil, ErrCloudEnclaveEvidence
	}
	if _, _, ok := cloudRegionDisclosure(question.Cloud, offer.ShapeMachineTypes[question.Shape], label); !ok {
		return nil, ErrCloudEnclaveEvidence
	}
	measure := func(ctx context.Context, plan CloudPlan) *cloudRegionObservation {
		host := cloudRegionHost(self.settings, plan)
		if host == "" || !current() || ctx.Err() != nil {
			return nil
		}
		bounded, cancel := context.WithTimeout(ctx, self.settings.RegionReadTimeout)
		defer cancel()
		duration := connect(bounded, host)
		if duration <= 0 || duration > self.settings.RegionReadTimeout || bounded.Err() != nil || !current() {
			return nil
		}
		return &cloudRegionObservation{label: label, roundTrip: duration, current: current}
	}
	rows, pick, err := self.compareEnclaveRegions(ctx, question, "", measure)
	if err != nil || len(rows) != len(offer.KindRegions[question.Kind]) || !current() {
		return nil, ErrCloudEnclaveEvidence
	}
	answer := make([]CloudRegionOffer, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		if cloudRegionHost(self.settings, row.plan) == "" {
			return nil, ErrCloudEnclaveEvidence
		}
		// Round up so that the display never suggests an ineligible
		// 50.000001 ms result met the 50 ms bound.
		answer = append(answer, CloudRegionOffer{
			Region: row.plan.Region, HourNanoUsd: row.hour, Label: row.label, Holder: row.holder,
			Disclosure: row.disclosure, RoundTripMicros: 1 + (row.roundTrip - 1).Microseconds(), Preferred: row == pick,
		})
	}
	if ctx.Err() != nil || !current() {
		return nil, ErrCloudEnclaveEvidence
	}
	return answer, nil
}
