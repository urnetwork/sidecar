//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The price table of AWS that every build carries (cloud_aws_prices.json), from AWS's own public price pages, with the
// date AWS gave them. build/cloud/awsprices writes it from AWS's public price files and compares it with them; a release
// isn't built with a table older than 35 days. The screen says the date beside the price.

package sidecar

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"sync"
)

//go:embed cloud_aws_prices.json
var cloudAwsPricesFile []byte

// The size of the VM's own disk, which the template gives it: the image and its logs, gone with the VM.
const CloudAwsBootDiskGiB = 20

var cloudAwsPrices = sync.OnceValues(func() (*CloudPriceTable, error) {
	return parseCloudAwsPrices(cloudAwsPricesFile)
})

// The table of data, read strictly.
func parseCloudAwsPrices(data []byte) (*CloudPriceTable, error) {
	file := struct {
		Format int    `json:"format"`
		Source string `json:"source"`
		CloudPriceTable
	}{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || decoder.More() || file.Format != 1 || file.Source == "" {
		return nil, fmt.Errorf("%w: the price file doesn't read", errCloudAwsSettings)
	}
	if err := checkCloudAwsPriceTable(&file.CloudPriceTable); err != nil {
		return nil, err
	}
	return &file.CloudPriceTable, nil
}

// A copy of the build's table, so no caller shares another's maps. A file that doesn't read is no table, and then no
// price is shown; TestCloudAwsPricesCoverEveryOffer refuses such a build.
func cloudAwsReleasePrices() *CloudPriceTable {
	table, err := cloudAwsPrices()
	if err != nil {
		return &CloudPriceTable{}
	}
	copied := &CloudPriceTable{
		Date: table.Date, VmNanoUsdPerHour: map[string]map[string]int64{},
		DiskGibNanoUsdPerHour: maps.Clone(table.DiskGibNanoUsdPerHour), AddressNanoUsdPerHour: maps.Clone(table.AddressNanoUsdPerHour),
	}
	for region, types := range table.VmNanoUsdPerHour {
		copied.VmNanoUsdPerHour[region] = maps.Clone(types)
	}
	return copied
}
