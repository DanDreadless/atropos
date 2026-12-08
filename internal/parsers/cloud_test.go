package parsers

import (
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Records shaped as the services write them (taken from real exports in
// the public samples, with their values changed).
const (
	ualSignIn  = `{"CreationTime":"2023-07-12T12:38:43","Id":"a1","Operation":"UserLoggedIn","OrganizationId":"8D4121ED-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Success","UserKey":"k","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"2a09:bac1:820:8::1a:9c","ObjectId":"00000002-0000-0000-c000-000000000000","UserId":"miriam@contoso.onmicrosoft.com","ExtendedProperties":[{"Name":"UserAgent","Value":"python-requests/2.31"},{"Name":"RequestType","Value":"OAuth2:Token"}]}`
	ualFailed  = `{"CreationTime":"2023-07-12T12:38:44","Id":"a2","Operation":"UserLoginFailed","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Failed","UserId":"henrietta@contoso.onmicrosoft.com","Workload":"AzureActiveDirectory","ClientIP":"203.0.113.9","LogonError":"InvalidUserNameOrPassword"}`
	ualForward = `{"CreationTime":"2024-03-10T21:04:43","Id":"a3","Operation":"Set-Mailbox","OrganizationId":"6d1aec86-7bc7-43d0-a02c-72c2d496f29b","RecordType":1,"ResultStatus":"True","UserId":"adam@contoso.onmicrosoft.com","Workload":"Exchange","ClientIP":"41.203.78.171:51234","ObjectId":"bob","Parameters":[{"Name":"Identity","Value":"bob"},{"Name":"ForwardingSmtpAddress","Value":"smtp:drop@example.net"},{"Name":"DeliverToMailboxAndForward","Value":"True"}]}`
	ualAudit   = `{"CreationTime":"2023-05-20T10:54:05","Id":"a4","Operation":"Set-AdminAuditLogConfig","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":1,"ResultStatus":"True","UserId":"stinger@contoso.onmicrosoft.com","Workload":"Exchange","ClientIP":"104.28.196.199:56806","Parameters":[{"Name":"UnifiedAuditLogIngestionEnabled","Value":"False"}]}`
	ualFile    = `{"CreationTime":"2024-01-02T03:04:05","Id":"a5","Operation":"FileDownloaded","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":6,"UserId":"eve@contoso.com","Workload":"SharePoint","ClientIP":"198.51.100.4","ObjectId":"https://contoso.sharepoint.com/sites/hr/Shared Documents/pay.xlsx","SiteUrl":"https://contoso.sharepoint.com/sites/hr/","SourceRelativeUrl":"Shared Documents","SourceFileName":"pay.xlsx"}`

	entraGraph     = `{"id":"r1","createdDateTime":"2026-05-30T07:43:10Z","userDisplayName":"Paul","userPrincipalName":"paul@contoso.com","userId":"u1","appId":"89bee1f7","appDisplayName":"Office365 Shell WCSS-Client","ipAddress":"137.184.112.155","clientAppUsed":"Browser","correlationId":"c1","conditionalAccessStatus":"success","isInteractive":true,"resourceDisplayName":"Microsoft Graph","status":{"errorCode":0},"deviceDetail":{"operatingSystem":"Linux","browser":"Firefox 114.0"},"location":{"city":"San Jose","state":"California","countryOrRegion":"US"},"homeTenantId":"FF2C1180-513c-41b6-9be2-525e6863989d"}`
	entraDiag      = `{"time":"2023-06-16T18:13:08.9527529Z","resourceId":"/tenants/fc69e276/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"NonInteractiveUserSignInLogs","tenantId":"fc69e276-e9e8-4af9-9002-1e410d77244e","resultType":"50126","callerIpAddress":"82.1.1.35","properties":{"id":"r2","createdDateTime":"2023-06-16T18:10:11.0181645+00:00","userPrincipalName":"sebastian@contoso.com","appDisplayName":"Azure Active Directory PowerShell","ipAddress":"82.1.1.35","status":{"errorCode":50126,"failureReason":"Invalid username or password."}}}`
	entraAuditDiag = `{"time":"2023-07-24T21:00:00Z","category":"AuditLogs","operationName":"Add member to role","tenantId":"fc69e276-e9e8-4af9-9002-1e410d77244e","callerIpAddress":"72.43.121.35","properties":{"activityDateTime":"2023-07-24T20:59:58.1Z","activityDisplayName":"Add member to role","category":"RoleManagement","result":"success","initiatedBy":{"user":{"userPrincipalName":"admin@contoso.com"}},"targetResources":[{"userPrincipalName":"eve@contoso.com","type":"User"},{"displayName":"Global Administrator","type":"Role"}]}}`

	trailConsole = `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","principalId":"AIDA1","arn":"arn:aws:iam::111111111111:user/bhavin","accountId":"111111111111","userName":"bhavin"},"eventTime":"2022-06-30T21:20:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"72.193.184.209","userAgent":"Mozilla/5.0","requestParameters":null,"responseElements":{"ConsoleLogin":"Success"},"additionalEventData":{"MFAUsed":"No"},"eventID":"e1","eventType":"AwsConsoleSignIn","recipientAccountId":"111111111111"}`
	trailFailed  = `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"111111111111","userName":"root-guess"},"eventTime":"2022-06-30T21:21:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","sourceIPAddress":"198.51.100.66","errorMessage":"Failed authentication","responseElements":{"ConsoleLogin":"Failure"},"recipientAccountId":"111111111111"}`
	trailStop    = `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"111111111111","userName":"bhavin","accessKeyId":"AKIA1"},"eventTime":"2022-06-30T21:26:49Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-west-2","sourceIPAddress":"72.193.184.209","requestParameters":{"name":"my-trail"},"responseElements":null,"recipientAccountId":"111111111111"}`
	trailService = `{"eventVersion":"1.05","userIdentity":{"type":"AWSService","invokedBy":"ec2.amazonaws.com"},"eventTime":"2022-06-30T21:30:00Z","eventSource":"sts.amazonaws.com","eventName":"AssumeRole","sourceIPAddress":"ec2.amazonaws.com","recipientAccountId":"111111111111"}`

	wsLogin = `{"kind":"admin#reports#activity","id":{"time":"2020-10-02T15:00:00.123Z","uniqueQualifier":"1","applicationName":"login","customerId":"C01"},"actor":{"callerType":"USER","email":"foo@example.com","profileId":"1"},"ipAddress":"67.43.156.13","events":[{"type":"login","name":"login_success","parameters":[{"name":"login_type","value":"google_password"},{"name":"is_suspicious","boolValue":false}]}]}`
	wsDrive = `{"kind":"admin#reports#activity","id":{"time":"2020-10-02T15:05:00Z","uniqueQualifier":"2","applicationName":"drive","customerId":"C01"},"actor":{"email":"foo@example.com"},"ipAddress":"67.43.156.13","events":[{"type":"access","name":"download","parameters":[{"name":"doc_title","value":"salaries.xlsx"},{"name":"visibility","value":"shared_externally"}]}]}`
	gcpLog  = `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"logging.googleapis.com","methodName":"google.logging.v2.ConfigServiceV2.DeleteSink","authenticationInfo":{"principalEmail":"ops@example.com"},"requestMetadata":{"callerIp":"203.0.113.50","callerSuppliedUserAgent":"gcloud"},"resourceName":"projects/p1/sinks/all"},"timestamp":"2024-02-03T04:05:06.789Z","resource":{"type":"logging_sink","labels":{"project_id":"p1"}},"logName":"projects/p1/logs/cloudaudit.googleapis.com%2Factivity"}`
)

func cloudRun(t *testing.T, name, data string) result {
	t.Helper()
	return run(t, write(t, name, []byte(data)), nil)
}

func evOf(t *testing.T, res result, typ string) Event {
	t.Helper()
	for _, e := range res.events {
		if e.Type == typ {
			return e
		}
	}
	t.Fatalf("no %s event among %d", typ, len(res.events))
	return Event{}
}

func TestM365AuditLog(t *testing.T) {
	// JSON lines, as the management activity API and the extractor tools write.
	res := cloudRun(t, "ual.jsonl", strings.Join([]string{ualSignIn, ualFailed, ualForward, ualAudit, ualFile}, "\n")+"\n")
	if res.err != nil || len(res.events) != 5 || len(res.warns) > 0 {
		t.Fatalf("%d events, %v %v", len(res.events), res.err, res.warns)
	}
	in := evOf(t, res, "sign-in")
	if in.Source != "m365" || in.Category != CatAccount || in.User != "miriam@contoso.onmicrosoft.com" || utc(in) != "2023-07-12T12:38:43Z" ||
		in.Stamp.ZoneFrom != "native-utc" || in.Fields["client_ip"] != "2a09:bac1:820:8::1a:9c" || in.Fields["sign_in"] != "success" ||
		in.Fields["service"] != "Microsoft 365 (tenant 8d4121ed-0008-406d-bff9-0d5bb312183c)" || in.Fields["user_agent"] != "python-requests/2.31" {
		t.Errorf("%+v", in)
	}
	if f := evOf(t, res, "sign-in-failed"); f.Fields["failure"] != "InvalidUserNameOrPassword" || !strings.Contains(f.Message, "InvalidUserNameOrPassword") {
		t.Errorf("%+v", f)
	}
	fw := evOf(t, res, "Set-Mailbox")
	if fw.Category != CatPersistence || fw.Fields["client_ip"] != "41.203.78.171" || !strings.Contains(fw.Message, "ForwardingSmtpAddress=smtp:drop@example.net") {
		t.Errorf("%+v", fw)
	}
	if a := evOf(t, res, "Set-AdminAuditLogConfig"); a.Category != CatSecurity || a.Fields["client_ip"] != "104.28.196.199" {
		t.Errorf("%+v", a)
	}
	if d := evOf(t, res, "FileDownloaded"); d.Category != CatFileOpening || d.Path != "Shared Documents/pay.xlsx" {
		t.Errorf("%+v %q", d, d.Path)
	}
	// One record alone in a file is that record, not a wrapper of its
	// Parameters.
	res = cloudRun(t, "one.json", ualForward)
	if len(res.events) != 1 || res.events[0].Type != "Set-Mailbox" {
		t.Errorf("single record: %+v", res.events)
	}
	// Search-UnifiedAuditLog's objects through ConvertTo-Json: AuditData as
	// an object, and as text.
	ps := `[{"RecordType":"ExchangeAdmin","CreationDate":"\/Date(1728364117000)\/","UserIds":"adam","Operations":"Set-Mailbox","AuditData":` + ualForward + `},` +
		`{"RecordType":"AzureActiveDirectoryStsLogon","CreationDate":"6/14/2023 1:14:02 PM","Operations":"UserLoggedIn","AuditData":` + jsonQuote(ualSignIn) + `}]`
	res = cloudRun(t, "ps.json", ps)
	if len(res.events) != 2 || res.events[0].Type != "Set-Mailbox" || res.events[1].Type != "sign-in" || !strings.HasSuffix(res.events[1].Ref, "(AuditData)") {
		t.Errorf("PowerShell: %+v", res.events)
	}
}

func jsonQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func csvQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func TestCloudCSV(t *testing.T) {
	// Search-UnifiedAuditLog | Export-Csv, with its #TYPE line; the
	// CreationDate is the exporter's own format and is not used.
	ual := "\xEF\xBB\xBF#TYPE Deserialized.Microsoft.Exchange.Management.SystemConfigurationTasks.AuditRecord\r\n" +
		`"RecordType","CreationDate","UserIds","Operations","AuditData","ResultIndex","ResultCount"` + "\r\n" +
		`"AzureActiveDirectoryStsLogon","7/12/2023 12:38:43 PM","miriam","UserLoggedIn",` + csvQuote(ualSignIn) + `,"1","2"` + "\r\n" +
		`"ExchangeAdmin","3/10/2024 9:04:43 PM","adam","Set-Mailbox",` + csvQuote(ualForward) + `,"2","2"` + "\r\n"
	res := cloudRun(t, "ual.csv", ual)
	if res.err != nil || len(res.events) != 2 || len(res.warns) > 0 {
		t.Fatalf("%d %v %v", len(res.events), res.err, res.warns)
	}
	if e := res.events[0]; e.Type != "sign-in" || utc(e) != "2023-07-12T12:38:43Z" || e.Ref != "row 1 (AuditData)" {
		t.Errorf("%+v", e)
	}
	// Purview's export: other columns, the same AuditData.
	purview := `RecordId,CreationDate,RecordType,Operation,UserId,AuditData,AssociatedAdminUnits,AssociatedAdminUnitsNames` + "\n" +
		`a5,2024-01-02T03:04:05.0000000Z,6,FileDownloaded,eve@contoso.com,` + csvQuote(ualFile) + `,,` + "\n"
	if res := cloudRun(t, "purview.csv", purview); len(res.events) != 1 || res.events[0].Type != "FileDownloaded" {
		t.Errorf("Purview: %+v %v", res.events, res.err)
	}
	// Entra's sign-in download from the admin centre.
	entra := "\xEF\xBB\xBF" + `"Date (UTC)","Request ID","User agent","Correlation ID","User ID","User","Username","Application","Application ID ","Resource","IP address","Location","Status","Sign-in error code","Failure reason","Client app","Device ID","Browser","Operating System","Multifactor authentication result","Conditional Access","Home tenant ID"` + "\n" +
		`"2026-05-30T07:43:10Z","r1","Mozilla/5.0","c1","u1","Paul","paul@contoso.com","Office 365","4765","Microsoft Graph","137.184.112.155","San Jose, California, US","Success","","Other.","Browser","","Firefox 114.0","Linux","MFA requirement satisfied by claim in the token","Success","ff2c1180"` + "\n" +
		`"2026-05-30T07:44:10Z","r2","Mozilla/5.0","c2","u1","Paul","paul@contoso.com","Office 365","4765","Microsoft Graph","198.51.100.7","Lagos, NG","Failure","50126","Invalid username or password.","Browser","","Chrome","Windows","","Not Applied","ff2c1180"` + "\n"
	res = cloudRun(t, "signins.csv", entra)
	if res.err != nil || len(res.events) != 2 {
		t.Fatalf("Entra CSV: %d %v %v", len(res.events), res.err, res.warns)
	}
	ok, bad := evOf(t, res, "sign-in"), evOf(t, res, "sign-in-failed")
	if ok.Source != "entra" || ok.Fields["client_ip"] != "137.184.112.155" || ok.User != "paul@contoso.com" || ok.Fields["location"] != "San Jose, California, US" ||
		ok.Fields["service"] != "Entra ID (tenant ff2c1180)" || ok.Fields["mfa_result"] == nil || ok.Fields["record"].(map[string]any)["Request ID"] != "r1" {
		t.Errorf("%+v", ok)
	}
	if bad.Fields["error_code"] != "50126" || !strings.Contains(bad.Message, "Invalid username or password.") {
		t.Errorf("%+v", bad)
	}
}

func TestEntraLogs(t *testing.T) {
	// Graph's answer, as saved from the API: the records under "value".
	res := cloudRun(t, "graph.json", `{"@odata.context":"x","value":[`+entraGraph+`]}`)
	if len(res.events) != 1 {
		t.Fatalf("%+v %v", res.events, res.err)
	}
	e := res.events[0]
	if e.Type != "sign-in" || e.Source != "entra" || utc(e) != "2026-05-30T07:43:10Z" || e.Fields["sign_in_kind"] != "interactive" ||
		e.Fields["service"] != "Entra ID (tenant ff2c1180-513c-41b6-9be2-525e6863989d)" || e.Fields["application"] != "Office365 Shell WCSS-Client" {
		t.Errorf("%+v", e)
	}
	// Azure Monitor's diagnostic records: a sign-in and a directory audit.
	res = cloudRun(t, "diag.json", entraDiag+"\n"+entraAuditDiag+"\n")
	if len(res.events) != 2 {
		t.Fatalf("%+v %v", res.events, res.err)
	}
	f := evOf(t, res, "sign-in-failed")
	if utc(f) != "2023-06-16T18:10:11.0181645Z" || f.Fields["sign_in_kind"] != "non-interactive" || f.Fields["error_code"] != "50126" ||
		f.Fields["record"].(map[string]any)["category"] != "NonInteractiveUserSignInLogs" {
		t.Errorf("%+v", f)
	}
	a := evOf(t, res, "Add member to role")
	if a.Category != CatAccount || a.User != "admin@contoso.com" || a.Fields["client_ip"] != "72.43.121.35" || !strings.Contains(a.Message, "eve@contoso.com, Global Administrator") {
		t.Errorf("%+v", a)
	}
	// The envelope's properties are kept as they were.
	if p := a.Fields["record"].(map[string]any)["properties"].(map[string]any); len(p) != 6 {
		t.Errorf("properties changed: %v", p)
	}
}

func TestCloudTrail(t *testing.T) {
	// A trail's file in S3 (once its gzip is off): the records under "Records".
	res := cloudRun(t, "trail.json", `{"Records":[`+strings.Join([]string{trailConsole, trailFailed, trailStop, trailService}, ",")+`]}`)
	if res.err != nil || len(res.events) != 4 {
		t.Fatalf("%d %v", len(res.events), res.err)
	}
	in := evOf(t, res, "sign-in")
	if in.Source != "cloudtrail" || in.User != "bhavin" || in.Fields["client_ip"] != "72.193.184.209" || in.Fields["mfa_used"] != "No" ||
		in.Fields["service"] != "AWS (account 111111111111)" || in.Fields["sign_in"] != "success" {
		t.Errorf("%+v", in)
	}
	if f := evOf(t, res, "sign-in-failed"); f.Fields["failure"] != "Failed authentication" {
		t.Errorf("%+v", f)
	}
	if s := evOf(t, res, "StopLogging"); s.Category != CatSecurity || !strings.Contains(s.Message, `{"name":"my-trail"}`) {
		t.Errorf("%+v", s)
	}
	if s := evOf(t, res, "AssumeRole"); s.Fields["client_ip"] != nil || s.Fields["invoked_by"] != "ec2.amazonaws.com" || s.User != "AWSService" {
		t.Errorf("%+v", s)
	}
	// aws cloudtrail lookup-events: the record is a string inside.
	res = cloudRun(t, "lookup.json", `{"Events":[{"EventId":"e1","EventName":"StopLogging","ReadOnly":"false","EventTime":"2022-06-30T21:26:49+00:00","Username":"bhavin","CloudTrailEvent":`+jsonQuote(trailStop)+`}]}`)
	if len(res.events) != 1 || res.events[0].Type != "StopLogging" || res.events[0].Ref != "record 1 (CloudTrailEvent)" {
		t.Errorf("lookup-events: %+v", res.events)
	}
}

func TestGoogleLogs(t *testing.T) {
	res := cloudRun(t, "reports.json", `{"kind":"admin#reports#activities","items":[`+wsLogin+`,`+wsDrive+`]}`)
	if len(res.events) != 2 {
		t.Fatalf("%+v %v", res.events, res.err)
	}
	in := evOf(t, res, "sign-in")
	if in.Source != "workspace" || in.Fields["service"] != "Google Workspace (customer C01)" || in.Fields["client_ip"] != "67.43.156.13" ||
		utc(in) != "2020-10-02T15:00:00.123Z" || !strings.Contains(in.Message, "login_type=google_password") {
		t.Errorf("%+v", in)
	}
	if d := evOf(t, res, "download"); d.Category != CatFileOpening || d.Path != "salaries.xlsx" {
		t.Errorf("%+v", d)
	}
	res = cloudRun(t, "gcp.json", gcpLog)
	if len(res.events) != 1 {
		t.Fatalf("%+v", res.events)
	}
	if g := res.events[0]; g.Source != "google-audit" || g.Type != "DeleteSink" || g.Category != CatSecurity || g.User != "ops@example.com" || g.Fields["service"] != "Google Cloud (p1)" {
		t.Errorf("%+v", g)
	}
}

// Damaged exports must not crash or hang; whatever is read is kept.
func TestCloudCorrupt(t *testing.T) {
	inputs := []string{
		strings.Join([]string{ualSignIn, ualForward, ualFile}, "\n"),
		`{"Records":[` + trailConsole + `,` + trailStop + `]}`,
		`[` + entraDiag + `,` + entraAuditDiag + `,` + entraGraph + `]`,
		`{"items":[` + wsLogin + `,` + wsDrive + `]}`,
		"\"RecordType\",\"AuditData\"\n\"x\"," + csvQuote(ualSignIn) + "\n\"y\"," + csvQuote(ualFailed) + "\n",
	}
	rng := rand.New(rand.NewSource(5))
	for round := 0; round < 400; round++ {
		b := []byte(inputs[round%len(inputs)])
		switch round % 3 {
		case 0:
			b = b[:rng.Intn(len(b))]
		default:
			for k := 0; k < 1+rng.Intn(6); k++ {
				b[rng.Intn(len(b))] = "{}[]\",:0aZx\n"[rng.Intn(12)]
			}
		}
		cloudRun(t, "x.json", string(b))
	}
}

// Public exports (fetched by scripts/fetch-testdata.sh): each record, row
// or line of each file is one event.
func TestCloudSamples(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "cloud")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("testdata/cloud not present: run scripts/fetch-testdata.sh")
	}
	want := map[string]int{
		"det-eng/t1110.003_msolspraywithsuccess_1.csv": 9, "det-eng/t1592.004_mfa_sweep.csv": 8, "det-eng/t1114.003_rule_mail_forward_same_dest.json": 2,
		"det-eng/t1110.003_o365spray_reporting.json": 14, "det-eng/t1562-UnifiedAuditlogIngestion-Stopped.json": 1,
		"splunk/o365_brute_force_login.json": 2541, "splunk/azuread_signin.log": 31, "splunk/aws_cloudtrail_events.json": 3,
		"elastic/test-login.log": 18, "elastic/test-drive.log": 36, "elastic/test-signinlogs-raw.log": 5, "elastic/test-non-interactive-user-sample.log": 15,
	}
	// Line 37 of test-drive.log has an empty id, so no time: kept in the
	// message above it, with a warning.
	warns := map[string]int{"elastic/test-drive.log": 1}
	var names []string
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	sources := map[string]bool{}
	for _, n := range names {
		res := run(t, filepath.Join(dir, filepath.FromSlash(n)), nil)
		if len(res.events) != want[n] || len(res.warns) != warns[n] {
			t.Errorf("%s: %d events, want %d; %v %v", n, len(res.events), want[n], res.err, res.warns)
		}
		for _, e := range res.events {
			sources[e.Source] = true
		}
	}
	if len(sources) != 4 || !sources["m365"] || !sources["entra"] || !sources["cloudtrail"] || !sources["workspace"] {
		t.Errorf("sources %v", sources)
	}
}
