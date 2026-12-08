package parsers

import "strings"

// ------------------------------------------------------- Okta ----

// oktaRecord: an event of Okta's System Log, as its API (/api/v1/logs) and
// the tools built on it give it.
func oktaRecord(m map[string]any) bool {
	return has(m, "uuid", "published", "eventType") && (obj(m["actor"]) != nil || obj(m["outcome"]) != nil)
}

// Okta's event types an examiner looks for (Okta's event type catalogue).
var oktaOps = map[string][]string{
	CatSecurity: {"policy.lifecycle.deactivate", "policy.lifecycle.delete", "policy.lifecycle.update", "policy.rule.deactivate", "policy.rule.delete",
		"policy.rule.update", "zone.deactivate", "zone.delete", "zone.update", "system.api_token.create", "system.api_token.revoke",
		"application.lifecycle.deactivate", "user.session.impersonation.initiate", "user.session.impersonation.grant",
		"user.account.report_suspicious_activity_by_enduser", "security.threat.detected", "system.log_stream.lifecycle.deactivate",
		"system.log_stream.lifecycle.delete"},
	CatAccount: {"user.lifecycle.create", "user.lifecycle.activate", "user.lifecycle.deactivate", "user.lifecycle.suspend", "user.lifecycle.unsuspend",
		"user.lifecycle.delete.initiated", "user.account.update_password", "user.account.reset_password", "user.account.lock",
		"user.account.unlock", "user.account.privilege.grant", "user.account.privilege.revoke", "group.privilege.grant", "group.user_membership.add",
		"group.user_membership.remove", "user.mfa.factor.activate", "user.mfa.factor.deactivate", "user.mfa.factor.reset_all",
		"user.mfa.factor.update", "user.session.end"},
	CatPersistence: {"application.lifecycle.create", "application.lifecycle.update", "app.oauth2.as.consent.grant", "app.oauth2.client.lifecycle.create",
		"system.idp.lifecycle.create", "system.idp.lifecycle.update", "application.user_membership.add"},
}

func oktaEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	stamp, ok := cloudTime(str(m["published"]))
	if !ok {
		return Event{}, false
	}
	typ := str(m["eventType"])
	actor := obj(m["actor"])
	account := firstNonEmpty(actor, "alternateId", "displayName", "id")
	client := obj(m["client"])
	ip := cloudIP(str(client["ipAddress"]))
	out := obj(m["outcome"])
	result := strings.ToLower(str(out["result"]))
	if r := str(out["reason"]); r != "" {
		result += ": " + r
	}
	f := cloudFields(m, "Okta", typ, account, ip, result)
	setField(f, "event_type", typ)
	setField(f, "legacy_event_type", str(m["legacyEventType"]))
	setField(f, "actor_type", str(actor["type"]))
	setField(f, "user_agent", str(obj(client["userAgent"])["rawUserAgent"]))
	setField(f, "severity", str(m["severity"]))
	setField(f, "uuid", str(m["uuid"]))
	setField(f, "session_id", str(obj(m["authenticationContext"])["externalSessionId"]))
	if g := obj(client["geographicalContext"]); g != nil {
		var where []string
		for _, k := range []string{"city", "state", "country"} {
			if s := str(g[k]); s != "" {
				where = append(where, s)
			}
		}
		setField(f, "client_location", strings.Join(where, ", "))
	}
	var targets []string
	for _, t := range arr(m["target"]) {
		to := obj(t)
		if n := firstNonEmpty(to, "alternateId", "displayName", "id"); n != "" {
			targets = append(targets, n+" ("+str(to["type"])+")")
		}
	}
	if len(targets) > 0 {
		f["targets"] = targets
	}
	cat := cloudCategory(typ, oktaOps)
	evType := typ
	outcome := strings.ToUpper(str(out["result"]))
	if typ == "user.session.start" {
		evType, cat = "sign-in", CatAccount
		f["sign_in"] = "success"
		if outcome != "SUCCESS" && outcome != "ALLOW" {
			evType, f["sign_in"] = "sign-in-failed", "failure"
		}
	}
	what := str(m["displayMessage"])
	if what == "" {
		what = typ
	}
	extra := ""
	if len(targets) > 0 {
		extra = "on " + strings.Join(targets, ", ")
	}
	return Event{Stamp: stamp, Type: evType, Category: cat, Source: "okta", Host: ctx.Host, User: clean(account),
		Message: cloudMessage("Okta", what, account, ip, result, extra), Fields: f, Ref: ref}, true
}

// ------------------------------------------- Azure activity log ----

// azureResourceLog: an Azure Monitor record in the common schema of
// resource and activity logs, as diagnostic settings send them to a storage
// account ({"records":[…]}) or an event hub. Entra's own categories are
// read by entraDiagnostic, which is asked first.
func azureResourceLog(m map[string]any) bool {
	return has(m, "time", "operationName", "resourceId") && (has(m, "resultType") || has(m, "level") || has(m, "callerIpAddress") || has(m, "identity"))
}

// azureActivityEventData: an activity log event as the portal's JSON, the REST
// API, Get-AzActivityLog and `az monitor activity-log list` give it.
func azureActivityEventData(m map[string]any) bool {
	return has(m, "eventTimestamp", "operationName") && (has(m, "eventDataId") || has(m, "correlationId") && has(m, "caller"))
}

// The control-plane operations an examiner looks for.
var azureOps = map[string][]string{
	CatSecurity: {"Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Insights/diagnosticSettings/write", "Microsoft.Insights/ActivityLogAlerts/delete",
		"Microsoft.Insights/ActivityLogAlerts/write", "Microsoft.Insights/logProfiles/delete", "Microsoft.Network/networkSecurityGroups/securityRules/write",
		"Microsoft.Network/networkSecurityGroups/securityRules/delete", "Microsoft.Network/networkSecurityGroups/write", "Microsoft.Security/policies/write",
		"Microsoft.Security/pricings/write", "Microsoft.Authorization/policyAssignments/delete", "Microsoft.Authorization/locks/delete",
		"Microsoft.KeyVault/vaults/accessPolicies/write", "Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Storage/storageAccounts/regenerateKey/action",
		"Microsoft.EventHub/namespaces/authorizationRules/listKeys/action", "Microsoft.Web/sites/publishxml/action"},
	CatAccount: {"Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/roleAssignments/delete", "Microsoft.Authorization/roleDefinitions/write",
		"Microsoft.Authorization/elevateAccess/action", "Microsoft.ManagedIdentity/userAssignedIdentities/write"},
	CatExecution: {"Microsoft.Compute/virtualMachines/runCommand/action", "Microsoft.Compute/virtualMachines/runCommands/write",
		"Microsoft.Automation/automationAccounts/jobs/write", "Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action"},
	CatPersistence: {"Microsoft.Compute/virtualMachines/extensions/write", "Microsoft.Automation/automationAccounts/runbooks/write",
		"Microsoft.Automation/automationAccounts/webhooks/write", "Microsoft.Logic/workflows/write", "Microsoft.Web/sites/functions/write"},
	CatDeletion: {"Microsoft.Compute/virtualMachines/delete", "Microsoft.Compute/disks/delete", "Microsoft.Compute/snapshots/delete",
		"Microsoft.Storage/storageAccounts/delete", "Microsoft.Resources/subscriptions/resourceGroups/delete", "Microsoft.KeyVault/vaults/delete"},
	CatFileOpening: {"Microsoft.Compute/disks/beginGetAccess/action", "Microsoft.Compute/snapshots/beginGetAccess/action"},
}

// azureClaim reads the caller from a token's claims.
func azureClaim(c map[string]any) string {
	return firstNonEmpty(c, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "upn", "unique_name", "name",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "appid", "http://schemas.microsoft.com/identity/claims/objectidentifier", "oid")
}

// azureSubscription reads the subscription out of a resource id.
func azureSubscription(id string) string {
	parts := strings.Split(id, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "subscriptions") {
			return strings.ToLower(parts[i+1])
		}
	}
	return ""
}

func valueOf(v any) string {
	if o := obj(v); o != nil {
		return firstNonEmpty(o, "value", "localizedValue")
	}
	return str(v)
}

func azureEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	eventData := azureActivityEventData(m)
	var raw, op, account, ip, result, category, resource string
	if eventData {
		raw, op = str(m["eventTimestamp"]), valueOf(m["operationName"])
		account = str(m["caller"])
		if account == "" {
			account = azureClaim(obj(m["claims"]))
		}
		ip = cloudIP(str(obj(m["httpRequest"])["clientIpAddress"]))
		result = valueOf(m["status"])
		if s := valueOf(m["subStatus"]); s != "" {
			result += " (" + s + ")"
		}
		category, resource = valueOf(m["category"]), str(m["resourceId"])
	} else {
		raw, op = str(m["time"]), str(m["operationName"])
		id := obj(m["identity"])
		account = azureClaim(obj(id["claims"]))
		if account == "" {
			account = str(obj(obj(id["authorization"])["evidence"])["principalId"])
		}
		account = firstNonEmptyStr(str(m["caller"]), account)
		ip = cloudIP(str(m["callerIpAddress"]))
		result = str(m["resultType"])
		if s := str(m["resultSignature"]); s != "" && s != result {
			result += " (" + s + ")"
		}
		category, resource = str(m["category"]), str(m["resourceId"])
	}
	stamp, ok := cloudTime(raw)
	if !ok {
		return Event{}, false
	}
	service := "Azure"
	if sub := azureSubscription(resource); sub != "" {
		service += " (subscription " + sub + ")"
	}
	f := cloudFields(m, service, op, account, ip, result)
	setField(f, "resource_id", resource)
	setField(f, "log_category", category)
	setField(f, "correlation_id", str(m["correlationId"]))
	setField(f, "level", valueOf(m["level"]))
	if eventData {
		setField(f, "event_data_id", str(m["eventDataId"]))
		setField(f, "authorization_action", str(obj(m["authorization"])["action"]))
		setField(f, "operation_name", valueOf(m["operationName"]))
	} else {
		setField(f, "authorization_action", str(obj(obj(m["identity"])["authorization"])["action"]))
	}
	cat := cloudCategory(op, azureOps) // case-insensitive: Microsoft writes operation names both ways
	what := op
	if category != "" {
		what += " [" + category + "]"
	}
	extra := ""
	if resource != "" {
		extra = resource
	}
	return Event{Stamp: stamp, Type: op, Category: cat, Source: "azure", Host: ctx.Host, User: clean(account),
		Message: cloudMessage(service, what, account, ip, result, extra), Fields: f, Ref: ref}, true
}

func firstNonEmptyStr(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
