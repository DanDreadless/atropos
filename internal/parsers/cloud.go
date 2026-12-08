package parsers

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Cloud audit trails: the Microsoft 365 unified audit log, Entra ID's
// sign-in and directory audit logs, AWS CloudTrail, and Google Workspace's
// activity reports (and Google's Cloud Logging audit records, the form
// Workspace logs take when exported there). Each is JSON in every export
// examiners meet (an array, JSON lines, an object wrapping the records, a
// CSV column holding JSON), so the records reach the text parser's JSON
// readers, which hand them here; a record is recognised by its fields,
// never by the file's name.
//
// Every record becomes one event at the time the service gives (UTC in all
// four). The account, the client's address and the operation are taken out
// into fields named alike across the services (account, client_ip,
// operation, service, result), and the whole record is kept. A sign-in has
// the type "sign-in" or "sign-in-failed" in every service, so one search
// finds them all; a successful one is a connection to the service from
// that address (store/observables.go). Categories come from short lists of
// operations an examiner looks for: tampering with logging is security,
// mail forwarding and inbox rules, consent to applications and new
// credentials are persistence, account and role changes are account,
// files deleted are deletion, files opened or downloaded are file-opening.

// cloudEvent makes the event for a record of a cloud audit trail. handled is
// false when m is no such record; ok is false when it is one whose time
// cannot be read.
func cloudEvent(ctx *Context, m map[string]any, ref string) (ev Event, handled, ok bool) {
	switch {
	case m365Record(m):
		ev, ok = m365Event(ctx, m, ref)
	case m365Wrapped(m) != nil:
		// Search-UnifiedAuditLog's own object (PowerShell's ConvertTo-Json,
		// or a CSV row): the record is its AuditData.
		ev, ok = m365Event(ctx, m365Wrapped(m), ref+" (AuditData)")
	case cloudTrailRecord(m):
		ev, ok = cloudTrailEvent(ctx, m, ref)
	case cloudTrailLookup(m):
		inner := map[string]any{}
		dec := json.NewDecoder(strings.NewReader(str(m["CloudTrailEvent"])))
		dec.UseNumber()
		if dec.Decode(&inner) != nil || !cloudTrailRecord(inner) {
			return Event{}, true, false
		}
		ev, ok = cloudTrailEvent(ctx, inner, ref+" (CloudTrailEvent)")
	case entraDiagnostic(m):
		ev, ok = entraDiagnosticEvent(ctx, m, ref)
	case entraSignIn(m):
		ev, ok = entraSignInEvent(ctx, m, ref, "")
	case entraAudit(m):
		ev, ok = entraAuditEvent(ctx, m, ref, "")
	case workspaceActivity(m):
		ev, ok = workspaceEvent(ctx, m, ref)
	case googleAuditLog(m):
		ev, ok = googleAuditEvent(ctx, m, ref)
	case oktaRecord(m):
		ev, ok = oktaEvent(ctx, m, ref)
	case azureResourceLog(m), azureActivityEventData(m):
		ev, ok = azureEvent(ctx, m, ref)
	default:
		return Event{}, false, false
	}
	return ev, true, ok
}

// ------------------------------------------------------------ common ----

func has(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

// cloudTime reads a service's time: RFC 3339 with its offset, or with none,
// which every one of these services documents as UTC (the unified log's
// CreationTime is written so).
func cloudTime(raw string) (timeutil.Stamp, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return timeutil.Stamp{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		if !timeutil.Plausible(t) {
			return timeutil.Stamp{}, false
		}
		_, off := t.Zone()
		if off == 0 {
			return timeutil.FromTimeNative(t, raw)
		}
		return timeutil.FromExplicit(t, raw), true
	}
	for _, l := range []string{"2006-01-02T15:04:05.9999999", "2006-01-02 15:04:05.9999999"} {
		if t, err := time.Parse(l, raw); err == nil {
			return timeutil.FromTimeNative(t, raw+" (UTC by the service's definition)")
		}
	}
	return timeutil.Stamp{}, false
}

// cloudIP gives a client address without a port ("1.2.3.4:5678",
// "[::1]:443"), or "" when the value is not an address (CloudTrail names
// an AWS service there when one acted for itself).
func cloudIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	return ""
}

// cloudFields starts an event's fields: the names alike across services,
// then the whole record (or its start, if very large).
func cloudFields(m map[string]any, service, operation, account, ip, result string) map[string]any {
	f := map[string]any{"service": service, "operation": operation}
	if account != "" {
		f["account"] = account
	}
	if ip != "" {
		f["client_ip"] = ip
	}
	if result != "" {
		f["result"] = result
	}
	compact, _ := json.Marshal(m)
	if len(compact) > 64<<10 {
		f["record_truncated"] = true
		f["record_prefix"] = trunc(string(compact), 64<<10)
	} else {
		f["record"] = m
	}
	return f
}

func setField(f map[string]any, k string, v any) {
	switch x := v.(type) {
	case nil:
		return
	case string:
		if x == "" {
			return
		}
	}
	f[k] = v
}

// cloudMessage puts the parts of a message together: what happened, who,
// from where, and how it ended.
func cloudMessage(service, what, account, ip, result, extra string) string {
	msg := service + ": " + what
	if account != "" {
		msg += " by " + account
	}
	if ip != "" {
		msg += " from " + ip
	}
	if result != "" {
		msg += " (" + result + ")"
	}
	if extra != "" {
		msg += ": " + extra
	}
	return trunc(clean(msg), maxMessage)
}

// cloudCategory looks an operation up in a service's lists, in a fixed
// order so the answer never depends on map order.
func cloudCategory(op string, lists map[string][]string) string {
	for _, cat := range []string{CatSecurity, CatPersistence, CatAccount, CatExecution, CatDeletion, CatFileOpening} {
		for _, o := range lists[cat] {
			if strings.EqualFold(o, op) {
				return cat
			}
		}
	}
	return CatLog
}

// ------------------------------------------------- Microsoft 365 UAL ----

// m365Record: an AuditData object of the unified audit log, as the
// management activity API, Search-UnifiedAuditLog and Purview give it.
func m365Record(m map[string]any) bool {
	return has(m, "CreationTime", "Operation", "RecordType") && (has(m, "Workload") || has(m, "OrganizationId"))
}

// m365Wrapped gives the record inside Search-UnifiedAuditLog's object, whose
// AuditData holds it as an object or as JSON text; nil if m is none.
func m365Wrapped(m map[string]any) map[string]any {
	ad, ok := m["AuditData"]
	if !ok {
		return nil
	}
	inner := obj(ad)
	if s, isStr := ad.(string); isStr {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&inner) != nil {
			return nil
		}
	}
	if inner == nil || !m365Record(inner) {
		return nil
	}
	return inner
}

// cloudRecord says whether m is a record of one of the cloud audit trails
// read here: a file holding just one is that record, not a wrapper around
// the arrays inside it.
func cloudRecord(m map[string]any) bool {
	return m365Record(m) || m365Wrapped(m) != nil || cloudTrailRecord(m) || cloudTrailLookup(m) || entraDiagnostic(m) || entraSignIn(m) ||
		entraAudit(m) || workspaceActivity(m) || googleAuditLog(m) || oktaRecord(m) || azureResourceLog(m) || azureActivityEventData(m)
}

// The operations of Entra ID's directory, as both the unified log (with a
// final full stop) and Entra's own audit log name them.
var entraDirectoryOps = map[string][]string{
	CatAccount: {"Add user", "Delete user", "Hard delete user", "Restore user", "Update user", "Change user password", "Reset user password",
		"Change user license", "Set force change user password", "Add member to role", "Remove member from role", "Add eligible member to role",
		"Add member to group", "Remove member from group", "Disable Strong Authentication", "Update StsRefreshTokenValidFrom Timestamp",
		"User registered security info", "User deleted security info", "Admin registered security info", "Admin deleted security info",
		"Add device", "Delete device", "Register device", "Add registered owner to device", "Add registered users to device"},
	CatPersistence: {"Consent to application", "Add service principal", "Add service principal credentials", "Update application – Certificates and secrets management",
		"Update application - Certificates and secrets management", "Add delegated permission grant", "Add app role assignment grant to user",
		"Add app role assignment to service principal", "Add application", "Add owner to application", "Add owner to service principal",
		"Set domain authentication", "Set federation settings on domain", "Add unverified domain", "Verify domain", "Add partner to company",
		"Add policy", "Update policy", "Update conditional access policy", "Delete conditional access policy"},
}

var m365Ops = map[string][]string{
	CatPersistence: {"New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "UpdateInboxRules", "New-TransportRule", "Set-TransportRule",
		"Add-MailboxPermission", "Add-RecipientPermission", "Add-MailboxFolderPermission", "Set-MailboxFolderPermission", "New-ManagementRoleAssignment",
		"Set-CASMailbox", "New-ApplicationAccessPolicy", "Set-OwaMailboxPolicy", "Add-ServicePrincipal"},
	CatSecurity: {"Set-AdminAuditLogConfig", "Set-MailboxAuditBypassAssociation", "Remove-DlpCompliancePolicy", "Set-DlpCompliancePolicy",
		"Remove-ProtectionAlert", "Disable-ProtectionAlert", "Set-OrganizationConfig", "Remove-ActivityAlert", "Set-AuditConfig",
		"Remove-AuditConfigurationPolicy", "Set-AntiPhishPolicy", "Remove-AntiPhishPolicy", "Set-HostedContentFilterPolicy",
		"Disable-AntiPhishRule", "Disable-HostedContentFilterRule", "Disable-MalwareFilterRule", "Disable-SafeAttachmentRule", "Disable-SafeLinksRule",
		"AlertTriggered", "AlertEntityGenerated", "AlertUpdated"},
	CatDeletion: {"FileDeleted", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin", "FileRecycled", "FolderDeleted",
		"FolderDeletedFirstStageRecycleBin", "FolderDeletedSecondStageRecycleBin", "FolderRecycled", "SoftDelete", "HardDelete", "MoveToDeletedItems"},
	CatFileOpening: {"FileAccessed", "FileAccessedExtended", "FilePreviewed", "FileDownloaded", "FileSyncDownloadedFull", "FileSyncDownloadedPartial",
		"MailItemsAccessed"},
}

// m365Param reads an Exchange cmdlet's parameter, or an extended property.
func m365Param(m map[string]any, key, name string) string {
	for _, p := range arr(m[key]) {
		if po := obj(p); strings.EqualFold(str(po["Name"]), name) {
			return str(po["Value"])
		}
	}
	return ""
}

func m365Event(ctx *Context, m map[string]any, ref string) (Event, bool) {
	stamp, ok := cloudTime(str(m["CreationTime"]))
	if !ok {
		return Event{}, false
	}
	op := str(m["Operation"])
	workload := str(m["Workload"])
	account := firstNonEmpty(m, "UserId", "UserKey")
	ip := ""
	for _, k := range []string{"ClientIP", "ClientIPAddress", "ActorIpAddress"} {
		if ip = cloudIP(str(m[k])); ip != "" {
			break
		}
	}
	result := str(m["ResultStatus"])
	service := "Microsoft 365"
	if org := str(m["OrganizationId"]); org != "" {
		service += " (tenant " + strings.ToLower(org) + ")"
	}
	f := cloudFields(m, service, op, account, ip, result)
	setField(f, "workload", workload)
	setField(f, "record_type", str(m["RecordType"]))
	setField(f, "object", str(m["ObjectId"]))
	ua := firstNonEmpty(m, "UserAgent", "ClientInfoString")
	if ua == "" {
		ua = m365Param(m, "ExtendedProperties", "UserAgent")
	}
	setField(f, "user_agent", ua)
	typ, cat := op, cloudCategory(strings.TrimSuffix(op, "."), m365Ops)
	if cat == CatLog {
		cat = cloudCategory(strings.TrimSuffix(op, "."), entraDirectoryOps)
	}
	what := op
	if workload != "" {
		what = workload + " " + op
	}
	var extra []string
	path := ""
	switch op {
	case "UserLoggedIn":
		typ, cat = "sign-in", CatAccount
		f["sign_in"] = "success"
	case "UserLoginFailed":
		typ, cat = "sign-in-failed", CatAccount
		f["sign_in"] = "failure"
		if e := firstNonEmpty(m, "LogonError", "ErrorNumber"); e != "" {
			f["failure"] = e
			extra = append(extra, e)
		}
	}
	// Exchange cmdlets: their parameters say what was set.
	if ps := arr(m["Parameters"]); len(ps) > 0 {
		params := map[string]any{}
		var names []string
		for _, p := range ps {
			po := obj(p)
			if n := str(po["Name"]); n != "" {
				params[n] = str(po["Value"])
				names = append(names, n)
			}
		}
		if len(params) > 0 {
			f["parameters"] = params
		}
		sort.Strings(names)
		for _, n := range names {
			lower := strings.ToLower(n)
			if strings.Contains(lower, "forward") || strings.Contains(lower, "redirect") || lower == "name" || lower == "identity" ||
				strings.HasPrefix(lower, "audit") || lower == "deletemessage" || lower == "movetofolder" || lower == "accessrights" || lower == "user" {
				extra = append(extra, n+"="+str(params[n]))
			}
		}
		if op == "Set-Mailbox" {
			for _, n := range names {
				lower := strings.ToLower(n)
				switch {
				case strings.Contains(lower, "forward"):
					cat = CatPersistence
				case strings.HasPrefix(lower, "audit") && cat == CatLog:
					cat = CatSecurity
				}
			}
		}
	}
	// SharePoint and OneDrive: the file.
	if u := firstNonEmpty(m, "SourceRelativeUrl", "SiteUrl"); u != "" || str(m["SourceFileName"]) != "" {
		if fn := str(m["SourceFileName"]); fn != "" {
			path = strings.TrimSuffix(u, "/") + "/" + fn
		} else if strings.HasPrefix(str(m["ObjectId"]), "http") {
			path = str(m["ObjectId"])
		}
		if path != "" {
			extra = append(extra, path)
		}
	}
	if mi := arr(m["Folders"]); op == "MailItemsAccessed" && len(mi) > 0 {
		n := 0
		for _, fo := range mi {
			n += len(arr(obj(fo)["FolderItems"]))
		}
		extra = append(extra, fmt.Sprintf("%d item(s) in %d folder(s)", n, len(mi)))
	}
	return Event{Stamp: stamp, Type: typ, Category: cat, Source: "m365", Host: ctx.Host, User: clean(account), Path: clean(path),
		Message: cloudMessage(service, what, account, ip, result, strings.Join(extra, "; ")), Fields: f, Ref: ref}, true
}

// ------------------------------------------------------------- Entra ----

var entraSignInCategories = map[string]string{
	"SignInLogs": "interactive", "NonInteractiveUserSignInLogs": "non-interactive", "ServicePrincipalSignInLogs": "service principal",
	"ManagedIdentitySignInLogs": "managed identity", "ADFSSignInLogs": "AD FS",
	"MicrosoftServicePrincipalSignInLogs": "Microsoft service principal",
}

// entraDiagnostic: a record of Entra's logs as Azure Monitor diagnostic
// settings send them (to a storage account, Log Analytics or an event hub).
func entraDiagnostic(m map[string]any) bool {
	cat := str(m["category"])
	_, signIn := entraSignInCategories[cat]
	return (signIn || cat == "AuditLogs") && obj(m["properties"]) != nil && has(m, "time")
}

// entraSignIn: a sign-in as Microsoft Graph, the Entra admin centre's JSON
// download and the tools built on them give it.
func entraSignIn(m map[string]any) bool {
	return has(m, "createdDateTime") && (has(m, "userPrincipalName") || has(m, "servicePrincipalId")) && obj(m["status"]) != nil
}

// entraAudit: a directory audit record as Microsoft Graph gives it.
func entraAudit(m map[string]any) bool {
	return has(m, "activityDateTime", "activityDisplayName") && (has(m, "initiatedBy") || has(m, "targetResources"))
}

func entraDiagnosticEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	// A copy: what the envelope supplies is added to it, and the record is
	// kept as it was read.
	p := map[string]any{}
	for k, v := range obj(m["properties"]) {
		p[k] = v
	}
	if str(m["category"]) == "AuditLogs" {
		if str(p["activityDateTime"]) == "" {
			p["activityDateTime"] = m["time"]
		}
		if str(p["activityDisplayName"]) == "" {
			p["activityDisplayName"] = m["operationName"]
		}
		ev, ok := entraAuditEvent(ctx, p, ref, str(m["tenantId"]))
		if ok && ev.Fields["client_ip"] == nil {
			if ip := cloudIP(str(m["callerIpAddress"])); ip != "" {
				ev.Fields["client_ip"] = ip
			}
		}
		if ok {
			ev.Fields["record"] = m
		}
		return ev, ok
	}
	if str(p["createdDateTime"]) == "" {
		p["createdDateTime"] = m["time"]
	}
	if str(p["ipAddress"]) == "" {
		p["ipAddress"] = m["callerIpAddress"]
	}
	if obj(p["status"]) == nil {
		code := str(m["resultType"])
		p["status"] = map[string]any{"errorCode": code, "failureReason": m["resultDescription"]}
	}
	ev, ok := entraSignInEvent(ctx, p, ref, str(m["tenantId"]))
	if ok {
		ev.Fields["sign_in_kind"] = entraSignInCategories[str(m["category"])]
		ev.Fields["record"] = m
	}
	return ev, ok
}

func entraService(tenant string) string {
	if tenant == "" {
		return "Entra ID"
	}
	return "Entra ID (tenant " + strings.ToLower(tenant) + ")"
}

func entraSignInEvent(ctx *Context, m map[string]any, ref, tenant string) (Event, bool) {
	stamp, ok := cloudTime(str(m["createdDateTime"]))
	if !ok {
		return Event{}, false
	}
	if tenant == "" {
		tenant = firstNonEmpty(m, "homeTenantId", "resourceTenantId", "tenantId")
	}
	service := entraService(tenant)
	account := firstNonEmpty(m, "userPrincipalName", "servicePrincipalName", "userDisplayName", "servicePrincipalId")
	ip := cloudIP(str(m["ipAddress"]))
	st := obj(m["status"])
	code := str(st["errorCode"])
	failed := code != "" && code != "0"
	result := "success"
	typ := "sign-in"
	if failed {
		result, typ = "failure "+code, "sign-in-failed"
	}
	app := firstNonEmpty(m, "appDisplayName", "appId")
	f := cloudFields(m, service, "sign-in to "+app, account, ip, result)
	f["sign_in"] = map[bool]string{false: "success", true: "failure"}[failed]
	setField(f, "error_code", code)
	setField(f, "failure", str(st["failureReason"]))
	setField(f, "additional_details", str(st["additionalDetails"]))
	setField(f, "application", app)
	setField(f, "resource", firstNonEmpty(m, "resourceDisplayName", "resourceId"))
	setField(f, "client_app", str(m["clientAppUsed"]))
	setField(f, "user_agent", str(m["userAgent"]))
	setField(f, "conditional_access", str(m["conditionalAccessStatus"]))
	setField(f, "authentication_requirement", str(m["authenticationRequirement"]))
	setField(f, "risk", firstNonEmpty(m, "riskLevelDuringSignIn", "riskState"))
	setField(f, "correlation_id", str(m["correlationId"]))
	setField(f, "request_id", str(m["id"]))
	if v, isBool := m["isInteractive"].(bool); isBool {
		f["sign_in_kind"] = map[bool]string{true: "interactive", false: "non-interactive"}[v]
	}
	if d := obj(m["deviceDetail"]); d != nil {
		setField(f, "device", firstNonEmpty(d, "displayName", "deviceId"))
		setField(f, "operating_system", str(d["operatingSystem"]))
		setField(f, "browser", str(d["browser"]))
	}
	loc := ""
	if l := obj(m["location"]); l != nil {
		var parts []string
		for _, k := range []string{"city", "state", "countryOrRegion"} {
			if s := str(l[k]); s != "" {
				parts = append(parts, s)
			}
		}
		loc = strings.Join(parts, ", ")
	} else {
		loc = str(m["location"])
	}
	setField(f, "location", loc)
	var extra []string
	if failed {
		if r := str(st["failureReason"]); r != "" {
			extra = append(extra, r)
		}
	}
	if loc != "" {
		extra = append(extra, loc)
	}
	what := "sign-in to " + app
	if failed {
		what = "failed sign-in to " + app
	}
	return Event{Stamp: stamp, Type: typ, Category: CatAccount, Source: "entra", Host: ctx.Host, User: clean(account),
		Message: cloudMessage(service, what, account, ip, "", strings.Join(extra, "; ")), Fields: f, Ref: ref}, true
}

func entraAuditEvent(ctx *Context, m map[string]any, ref, tenant string) (Event, bool) {
	stamp, ok := cloudTime(str(m["activityDateTime"]))
	if !ok {
		return Event{}, false
	}
	service := entraService(tenant)
	op := str(m["activityDisplayName"])
	by := obj(m["initiatedBy"])
	account, ip := "", ""
	if u := obj(by["user"]); u != nil {
		account = firstNonEmpty(u, "userPrincipalName", "displayName", "id")
		ip = cloudIP(str(u["ipAddress"]))
	} else if a := obj(by["app"]); a != nil {
		account = firstNonEmpty(a, "displayName", "servicePrincipalName", "appId")
	}
	result := str(m["result"])
	if r := str(m["resultReason"]); r != "" {
		result += ": " + r
	}
	f := cloudFields(m, service, op, account, ip, result)
	setField(f, "audit_category", str(m["category"]))
	setField(f, "logged_by", str(m["loggedByService"]))
	setField(f, "correlation_id", str(m["correlationId"]))
	var targets []string
	for _, t := range arr(m["targetResources"]) {
		to := obj(t)
		if n := firstNonEmpty(to, "userPrincipalName", "displayName", "id"); n != "" {
			targets = append(targets, n)
		}
	}
	if len(targets) > 0 {
		f["targets"] = targets
	}
	return Event{Stamp: stamp, Type: op, Category: cloudCategory(op, entraDirectoryOps), Source: "entra", Host: ctx.Host, User: clean(account),
		Message: cloudMessage(service, op, account, ip, result, strings.Join(targets, ", ")), Fields: f, Ref: ref}, true
}

// -------------------------------------------------------- CloudTrail ----

func cloudTrailRecord(m map[string]any) bool {
	return has(m, "eventVersion", "eventTime", "eventSource", "eventName")
}

// cloudTrailLookup: an event as `aws cloudtrail lookup-events` gives it,
// with the record itself as a string.
func cloudTrailLookup(m map[string]any) bool {
	return has(m, "EventId", "EventName", "CloudTrailEvent")
}

var cloudTrailOps = map[string][]string{
	CatSecurity: {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors", "DeleteFlowLogs", "DeleteDetector",
		"UpdateDetector", "DisassociateFromMasterAccount", "DisassociateMembers", "StopMonitoringMembers", "DeleteMembers", "DeleteConfigRule",
		"StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteDeliveryChannel", "DisableSecurityHub", "BatchDisableStandards",
		"DeleteLogGroup", "DeleteLogStream", "PutRetentionPolicy", "DisableEbsEncryptionByDefault", "DeleteAccountPublicAccessBlock",
		"PutBucketLogging", "DeleteBucketPolicy", "PutBucketAcl", "PutBucketPolicy", "DeleteWebACL", "UpdateWebACL", "DisableKey", "ScheduleKeyDeletion",
		"DeleteAlarms", "DisableAlarmActions", "DeleteRuleGroup"},
	CatAccount: {"CreateUser", "DeleteUser", "CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile", "CreateAccessKey", "UpdateAccessKey",
		"DeleteAccessKey", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "DetachUserPolicy", "DetachRolePolicy", "PutUserPolicy",
		"PutRolePolicy", "PutGroupPolicy", "AddUserToGroup", "RemoveUserFromGroup", "CreateRole", "DeleteRole", "UpdateAssumeRolePolicy",
		"CreateVirtualMFADevice", "EnableMFADevice", "DeactivateMFADevice", "DeleteVirtualMFADevice", "ChangePassword", "GetFederationToken",
		"CreatePolicyVersion", "SetDefaultPolicyVersion", "CreateSAMLProvider", "UpdateSAMLProvider", "CreateOpenIDConnectProvider",
		"PasswordRecoveryRequested", "PasswordRecoveryCompleted", "SwitchRole"},
	CatPersistence: {"CreateFunction20150331", "UpdateFunctionCode20150331v2", "UpdateFunctionConfiguration20150331v2", "AddPermission20150331v2",
		"CreateEventSourceMapping20150331", "PutRule", "PutTargets", "CreateInstanceProfile", "AddRoleToInstanceProfile", "ImportKeyPair", "CreateKeyPair",
		"UploadSSHPublicKey", "SendSSHPublicKey", "ModifyImageAttribute", "ModifySnapshotAttribute", "SharedSnapshotCopyInitiated"},
	CatExecution:   {"SendCommand", "StartSession", "ResumeSession", "Invoke", "SendSerialConsoleSSHPublicKey", "StartAutomationExecution"},
	CatDeletion:    {"DeleteObject", "DeleteObjects"},
	CatFileOpening: {"GetObject", "SelectObjectContent"},
}

func cloudTrailEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	stamp, ok := cloudTime(str(m["eventTime"]))
	if !ok {
		return Event{}, false
	}
	name := str(m["eventName"])
	src := str(m["eventSource"])
	ui := obj(m["userIdentity"])
	account := firstNonEmpty(ui, "userName", "arn", "principalId")
	if account == "" {
		if sc := obj(obj(ui["sessionContext"])["sessionIssuer"]); sc != nil {
			account = firstNonEmpty(sc, "userName", "arn")
		}
	}
	if account == "" {
		account = firstNonEmpty(ui, "type", "invokedBy")
	}
	ip := cloudIP(str(m["sourceIPAddress"]))
	acct := firstNonEmpty(m, "recipientAccountId")
	if acct == "" {
		acct = str(ui["accountId"])
	}
	service := "AWS"
	if acct != "" {
		service += " (account " + acct + ")"
	}
	result := ""
	if e := str(m["errorCode"]); e != "" {
		result = "failed: " + e
	}
	f := cloudFields(m, service, src+" "+name, account, ip, result)
	setField(f, "event_source", src)
	setField(f, "event_name", name)
	setField(f, "region", str(m["awsRegion"]))
	setField(f, "identity_type", str(ui["type"]))
	setField(f, "access_key", str(ui["accessKeyId"]))
	setField(f, "user_agent", str(m["userAgent"]))
	setField(f, "error_code", str(m["errorCode"]))
	setField(f, "error_message", str(m["errorMessage"]))
	setField(f, "event_id", str(m["eventID"]))
	if !strings.Contains(str(m["sourceIPAddress"]), ".") || ip == "" {
		setField(f, "invoked_by", str(m["sourceIPAddress"]))
	}
	typ, cat := name, cloudCategory(name, cloudTrailOps)
	var extra []string
	if name == "ConsoleLogin" {
		outcome := str(obj(m["responseElements"])["ConsoleLogin"])
		failed := outcome != "Success" || result != ""
		typ, cat = "sign-in", CatAccount
		f["sign_in"] = "success"
		if failed {
			typ = "sign-in-failed"
			f["sign_in"] = "failure"
			if result == "" {
				result = "failed"
			}
			setField(f, "failure", firstNonEmpty(m, "errorMessage"))
		}
		f["result"] = map[bool]string{false: "success", true: result}[failed]
		if mfa := str(obj(m["additionalEventData"])["MFAUsed"]); mfa != "" {
			f["mfa_used"] = mfa
			extra = append(extra, "MFA used: "+mfa)
		}
	}
	if rp := m["requestParameters"]; rp != nil {
		b, _ := json.Marshal(rp)
		if s := string(b); s != "null" && s != "{}" {
			extra = append(extra, trunc(s, 300))
		}
	}
	what := name + " (" + strings.TrimSuffix(src, ".amazonaws.com") + ")"
	if name == "ConsoleLogin" {
		what = "console sign-in"
		if typ == "sign-in-failed" {
			what = "failed console sign-in"
		}
	}
	return Event{Stamp: stamp, Type: typ, Category: cat, Source: "cloudtrail", Host: ctx.Host, User: clean(account),
		Message: cloudMessage(service, what, account, ip, result, strings.Join(extra, "; ")), Fields: f, Ref: ref}, true
}

// ---------------------------------------------------- Google Workspace ----

// workspaceActivity: an activity of the Admin SDK Reports API.
func workspaceActivity(m map[string]any) bool {
	id := obj(m["id"])
	return (str(m["kind"]) == "admin#reports#activity" || (id != nil && has(id, "time", "applicationName"))) && m["events"] != nil
}

// googleAuditLog: a Cloud Logging entry holding an audit log record, the
// form Workspace's logs take when shared with Google Cloud.
func googleAuditLog(m map[string]any) bool {
	pp := obj(m["protoPayload"])
	return pp != nil && strings.HasSuffix(str(pp["@type"]), "google.cloud.audit.AuditLog") && has(m, "timestamp")
}

var workspaceOps = map[string][]string{
	CatAccount: {"create_user", "delete_user", "change_password", "grant_admin_privilege", "revoke_admin_privilege", "assign_role", "unassign_role",
		"suspend_user", "unsuspend_user", "change_user_name", "add_group_member", "remove_group_member", "password_edit", "2sv_enroll",
		"recovery_email_edit", "recovery_phone_edit", "recovery_secret_qa_edit", "titanium_enroll", "change_two_step_verification_enrollment"},
	CatSecurity: {"2sv_disable", "account_disabled_password_leak", "account_disabled_spamming", "account_disabled_spamming_through_relay",
		"account_disabled_hijacked", "account_disabled_generic", "suspicious_login", "suspicious_login_less_secure_app", "suspicious_programmatic_login",
		"gov_attack_warning", "login_verification", "titanium_unenroll", "alert_center_view", "delete_alert", "change_application_setting"},
	CatPersistence: {"authorize", "add_to_trusted_oauth2_apps", "allow_service_for_oauth2_access", "email_forwarding_change", "email_forwarding_out_of_domain",
		"create_email_monitor", "add_mobile_application_to_whitelist", "create_gmail_setting", "change_gmail_setting", "authorize_api_client_access",
		"create_application_specific_password"},
	CatDeletion:    {"delete", "trash"},
	CatFileOpening: {"view", "download", "preview", "print"},
}

// workspaceParams reads an activity event's parameters into a map.
func workspaceParams(e map[string]any) map[string]any {
	out := map[string]any{}
	for _, p := range arr(e["parameters"]) {
		po := obj(p)
		n := str(po["name"])
		if n == "" {
			continue
		}
		for _, k := range []string{"value", "intValue", "boolValue", "multiValue", "multiIntValue", "messageValue", "multiMessageValue"} {
			if v, ok := po[k]; ok {
				out[n] = v
				break
			}
		}
	}
	return out
}

func workspaceEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	id := obj(m["id"])
	stamp, ok := cloudTime(str(id["time"]))
	if !ok {
		return Event{}, false
	}
	app := str(id["applicationName"])
	actor := obj(m["actor"])
	account := firstNonEmpty(actor, "email", "profileId", "key")
	ip := cloudIP(str(m["ipAddress"]))
	service := "Google Workspace"
	if c := str(id["customerId"]); c != "" {
		service += " (customer " + c + ")"
	}
	// One activity may hold several events (most hold one); it becomes one
	// event named by the first, with all of them in its fields.
	evs := arr(m["events"])
	if one := obj(m["events"]); one != nil {
		evs = []any{one}
	}
	var names []string
	var list []any
	var first map[string]any
	for _, e := range evs {
		eo := obj(e)
		if eo == nil {
			continue
		}
		if first == nil {
			first = eo
		}
		names = append(names, str(eo["name"]))
		list = append(list, map[string]any{"type": str(eo["type"]), "name": str(eo["name"]), "parameters": workspaceParams(eo)})
	}
	name := ""
	params := map[string]any{}
	if first != nil {
		name, params = str(first["name"]), workspaceParams(first)
	}
	f := cloudFields(m, service, app+" "+name, account, ip, "")
	setField(f, "application", app)
	setField(f, "event_type", str(first["type"]))
	setField(f, "actor_type", str(actor["callerType"]))
	if len(list) > 0 {
		f["events"] = list
	}
	typ, cat := name, cloudCategory(name, workspaceOps)
	if app == "token" && name == "authorize" {
		cat = CatPersistence
	} else if app != "drive" && (cat == CatDeletion || cat == CatFileOpening) {
		cat = CatLog // Drive's words: in another application they mean something else
	}
	if str(first["type"]) == "account_warning" {
		cat = CatSecurity
	}
	result := ""
	switch {
	case app == "login" && name == "login_success":
		typ, cat = "sign-in", CatAccount
		f["sign_in"] = "success"
	case app == "login" && name == "login_failure":
		typ, cat = "sign-in-failed", CatAccount
		f["sign_in"] = "failure"
		result = "failed"
		setField(f, "failure", str(params["login_failure_type"]))
	}
	setField(f, "result", result)
	path := ""
	var extra []string
	if t := str(params["doc_title"]); t != "" {
		path = t
		extra = append(extra, t)
	}
	for _, k := range []string{"login_type", "login_failure_type", "visibility", "target_user", "new_value", "app_name", "USER_EMAIL", "affected_email_address", "SETTING_NAME", "NEW_VALUE", "email_forwarding_destination_address"} {
		if v := str(params[k]); v != "" {
			extra = append(extra, k+"="+v)
		}
	}
	what := app + " " + strings.Join(names, ", ")
	return Event{Stamp: stamp, Type: typ, Category: cat, Source: "workspace", Host: ctx.Host, User: clean(account), Path: clean(path),
		Message: cloudMessage(service, what, account, ip, result, strings.Join(extra, "; ")), Fields: f, Ref: ref}, true
}

var googleAuditOps = map[string][]string{
	CatSecurity: {"google.logging.v2.ConfigServiceV2.DeleteSink", "google.logging.v2.ConfigServiceV2.UpdateSink", "google.logging.v2.ConfigServiceV2.DeleteExclusion",
		"google.logging.v2.ConfigServiceV2.CreateExclusion", "google.logging.v2.LoggingServiceV2.DeleteLog", "google.logging.v2.ConfigServiceV2.UpdateCmekSettings"},
	CatAccount: {"SetIamPolicy", "google.iam.admin.v1.CreateServiceAccount", "google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.DeleteServiceAccount",
		"google.iam.admin.v1.DisableServiceAccount", "google.iam.admin.v1.EnableServiceAccount", "google.iam.admin.v1.UploadServiceAccountKey"},
}

func googleAuditEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	stamp, ok := cloudTime(str(m["timestamp"]))
	if !ok {
		return Event{}, false
	}
	pp := obj(m["protoPayload"])
	svc := str(pp["serviceName"])
	method := str(pp["methodName"])
	account := str(obj(pp["authenticationInfo"])["principalEmail"])
	rm := obj(pp["requestMetadata"])
	ip := cloudIP(str(rm["callerIp"]))
	service := "Google Cloud"
	if strings.HasSuffix(svc, ".googleapis.com") && (strings.HasPrefix(svc, "login.") || strings.HasPrefix(svc, "admin.")) {
		service = "Google Workspace"
	}
	if r := obj(m["resource"]); r != nil {
		if l := obj(r["labels"]); l != nil {
			if p := firstNonEmpty(l, "project_id", "customer_id", "organization_id"); p != "" {
				service += " (" + p + ")"
			}
		}
	}
	result := ""
	if st := obj(pp["status"]); st != nil && str(st["code"]) != "" && str(st["code"]) != "0" {
		result = "failed: " + firstNonEmpty(st, "message", "code")
	}
	f := cloudFields(m, service, method, account, ip, result)
	setField(f, "service_name", svc)
	setField(f, "method", method)
	setField(f, "resource_name", str(pp["resourceName"]))
	setField(f, "user_agent", str(rm["callerSuppliedUserAgent"]))
	setField(f, "log_name", str(m["logName"]))
	typ := method
	if i := strings.LastIndexByte(method, '.'); i >= 0 {
		typ = method[i+1:]
	}
	cat := cloudCategory(method, googleAuditOps)
	if cat == CatLog {
		cat = cloudCategory(typ, googleAuditOps)
	}
	// Workspace's own records carry their event under metadata.
	if md := obj(pp["metadata"]); md != nil {
		for _, e := range arr(md["event"]) {
			eo := obj(e)
			n := str(eo["eventName"])
			if n == "" {
				continue
			}
			typ = n
			if c := cloudCategory(n, workspaceOps); c != CatLog {
				cat = c
			}
			break
		}
	}
	switch {
	case strings.EqualFold(typ, "login_success") || strings.HasSuffix(method, "LoginService.loginSuccess"):
		typ, cat = "sign-in", CatAccount
		f["sign_in"] = "success"
	case strings.EqualFold(typ, "login_failure") || strings.HasSuffix(method, "LoginService.loginFailure"):
		typ, cat = "sign-in-failed", CatAccount
		f["sign_in"] = "failure"
		if result == "" {
			result = "failed"
		}
	}
	return Event{Stamp: stamp, Type: typ, Category: cat, Source: "google-audit", Host: ctx.Host, User: clean(account),
		Message: cloudMessage(service, method, account, ip, result, str(pp["resourceName"])), Fields: f, Ref: ref}, true
}
