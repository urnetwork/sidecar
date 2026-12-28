// sidecar.json's fields (state_json.go) and the format they make.

package sidecar

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// An older ur does not decode a sidecar.json with a field it does not know. Whoever changes this list raises
// urDaemonStateFormat (cli's daemon_release.go) with it, so that an older ur says so before it opens anything.
func TestStateDocumentFieldsAreFormatOnes(t *testing.T) {
	want := map[reflect.Type]string{
		reflect.TypeFor[sidecarStateDocument]():   "version instance_id machine_id_hash urls networks pass_attempt_millis retained_networks lost_unlock_generation logged_network_ids erasing_networks left_stores",
		reflect.TypeFor[sidecarErasingNetwork]():  "network_id sidecar_id network_name",
		reflect.TypeFor[sidecarLeftStores]():      "network_id kept elsewhere left_at_millis sidecar_ids store_place_id network_name",
		reflect.TypeFor[SidecarNetworkRecord]():   "network_id client_id sidecar_id connect_instance_id child parent_client_id generation replace_required member_id store_place_id network_name",
		reflect.TypeFor[sidecarStateUrls]():       "api_url platform_url auth_url evs_url gkm_url sockets_url dns_url",
		reflect.TypeFor[sidecarRetainedNetwork](): "network_id old_sidecar_id retained_at_millis replacement_committed member_id record returning wrap set_aside leaving removing",
	}
	for document, names := range want {
		fields := []string{}
		for i := range document.NumField() {
			name, _, _ := strings.Cut(document.Field(i).Tag.Get("json"), ",")
			fields = append(fields, name)
		}
		if !slices.Equal(fields, strings.Fields(names)) {
			t.Errorf("%s has the fields %v, not %s: raise urDaemonStateFormat with this list", document, fields, names)
		}
	}
}
