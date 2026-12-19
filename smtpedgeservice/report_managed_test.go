// Check that managed DMARC reports retain masked source prefixes.
package smtpedgeservice

import "testing"

// A reporter can name third-party senders only by prefix. Their counts
// stay out of the ordinary sending counters even under a valid token.
func TestMailDnsDmarcSourcesAreMasked(t *testing.T) {
	xml := `<feedback><report_metadata><report_id>sample</report_id></report_metadata>
<record><row><source_ip>203.0.113.56</source_ip><count>12</count><policy_evaluated>
<reason><type>forwarded</type></reason><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>shop.example</header_from></identifiers></record>
<record><row><source_ip>2001:db8:1234:5678::9</source_ip><count>2</count><policy_evaluated>
<dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>shop.example</header_from></identifiers></record></feedback>`
	rows, err := parseSmtpDmarcXml([]byte(xml), DefaultSmtpEdgeSettings())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows.Rows) != 0 || len(rows.sources) != 2 || rows.sources[0].Prefix.String() != "203.0.113.0/24" ||
		rows.sources[0].OverrideReason != "forwarded" || rows.sources[0].MessageCount != 12 || rows.sources[0].DkimPass ||
		rows.sources[1].Prefix.String() != "2001:db8:1234::/48" || !rows.sources[1].DkimPass || rows.sources[1].SpfPass {
		t.Fatalf("masked rows %+v", rows)
	}
}
