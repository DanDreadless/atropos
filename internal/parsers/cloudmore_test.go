package parsers

import (
	"path/filepath"
	"strings"
	"testing"
)

// An Azure activity log event as the portal, the REST API and
// Get-AzActivityLog give it (Microsoft's activity log event schema).
const azureEventData = `[{"authorization":{"action":"Microsoft.Authorization/roleAssignments/write","scope":"/subscriptions/0000AAAA-1111-2222-3333-444455556666/resourceGroups/rg1"},"caller":"admin@contoso.example","channels":"Operation","claims":{"appid":"c44b4083-3bb0-49c1-b47d-974e53cbdf3c"},"correlationId":"11111111-2222-3333-4444-555555555555","description":"","eventDataId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","eventName":{"value":"EndRequest","localizedValue":"End request"},"category":{"value":"Administrative","localizedValue":"Administrative"},"eventTimestamp":"2024-04-02T10:11:12.1234567Z","httpRequest":{"clientRequestId":"x","clientIpAddress":"198.51.100.20","method":"PUT"},"level":"Informational","operationName":{"value":"Microsoft.Authorization/roleAssignments/write","localizedValue":"Create role assignment"},"resourceId":"/subscriptions/0000AAAA-1111-2222-3333-444455556666/resourceGroups/rg1/providers/Microsoft.Authorization/roleAssignments/r1","status":{"value":"Succeeded","localizedValue":"Succeeded"},"subStatus":{"value":"Created","localizedValue":"Created (HTTP Status Code: 201)"},"submissionTimestamp":"2024-04-02T10:13:00.0Z","subscriptionId":"0000AAAA-1111-2222-3333-444455556666"}]`

const oktaFailed = `{"actor":{"alternateId":"eve@example.com","displayName":"Eve","id":"00u1","type":"User"},"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"curl/8.0"}},"displayMessage":"User login to Okta","eventType":"user.session.start","outcome":{"reason":"INVALID_CREDENTIALS","result":"FAILURE"},"published":"2024-04-02T09:00:00.000Z","severity":"WARN","uuid":"u-1","version":"0"}`

func TestAzureActivityLog(t *testing.T) {
	res := cloudRun(t, "activity.json", azureEventData)
	if len(res.events) != 1 || res.err != nil {
		t.Fatalf("%+v %v", res.events, res.err)
	}
	e := res.events[0]
	if utc(e) != "2024-04-02T10:11:12.1234567Z" || e.Source != "azure" || e.Category != CatAccount || e.User != "admin@contoso.example" ||
		e.Fields["client_ip"] != "198.51.100.20" || e.Fields["result"] != "Succeeded (Created)" ||
		e.Fields["service"] != "Azure (subscription 0000aaaa-1111-2222-3333-444455556666)" || e.Fields["log_category"] != "Administrative" {
		t.Errorf("%+v", e)
	}
	// The form diagnostic settings write to a storage account, wrapped in
	// {"records":[…]}, from Elastic's integration tests.
	p := filepath.Join("..", "..", "testdata", "cloud", "elastic", "test-activitylogs-raw.log")
	if !exists(p) {
		t.Skip("no sample; run scripts/fetch-testdata.sh")
	}
	r := run(t, p, nil)
	if len(r.events) != 3 || len(r.warns) != 0 {
		t.Fatalf("%d events %v", len(r.events), r.warns)
	}
	e = r.events[0]
	if utc(e) != "2019-10-24T00:13:46.3554259Z" || e.Category != CatSecurity || e.Fields["client_ip"] != "81.2.69.144" || e.Fields["result"] != "Start (Started.)" ||
		e.Fields["authorization_action"] != "Microsoft.EventHub/namespaces/authorizationRules/listKeys/action" {
		t.Errorf("%+v", e)
	}
}

func TestOkta(t *testing.T) {
	res := cloudRun(t, "okta.json", oktaFailed)
	if len(res.events) != 1 {
		t.Fatalf("%+v %v", res.events, res.err)
	}
	e := res.events[0]
	if e.Type != "sign-in-failed" || e.Fields["sign_in"] != "failure" || e.User != "eve@example.com" || e.Fields["result"] != "failure: INVALID_CREDENTIALS" ||
		e.Source != "okta" || !strings.Contains(e.Message, "from 203.0.113.9") {
		t.Errorf("%+v", e)
	}
	p := filepath.Join("..", "..", "testdata", "cloud", "elastic", "test-okta-system-events.log")
	if !exists(p) {
		t.Skip("no sample; run scripts/fetch-testdata.sh")
	}
	r := run(t, p, nil)
	n := map[string]int{}
	for _, e := range r.events {
		n[e.Type]++
	}
	// One record's time is written "19: 49: 51" (a corner case of Elastic's tests): kept, and warned about.
	if len(r.events) != 28 || n["sign-in"] != 6 || n["user.session.end"] != 6 || len(r.warns) != 1 || !strings.Contains(r.warns[0], "1 JSON records had no time") {
		t.Errorf("%d events %v %v", len(r.events), n, r.warns)
	}
}
