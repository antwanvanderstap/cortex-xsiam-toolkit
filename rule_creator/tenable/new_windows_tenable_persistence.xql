// NEW: KB SIEM - Tenable Account Persistence or Account Manipulation (Windows).
// Any source, any host: a Tenable account installs a service, creates or changes a
// scheduled task, creates/enables/resets an account, adds a member to a privileged
// group, clears the security log or changes audit policy. A credentialed scan does
// none of these. 30-day PROD baseline (2026-10-26): 0 rows once an account changing
// its own password (4738, CyberArk rotation on the DCs, 292 events) is excluded.
dataset = microsoft_windows_raw
| filter event_id in (4697, 4698, 4702, 4720, 4722, 4724, 4726, 4728, 4732, 4738, 4756, 7045, 1102, 4719)
| alter sourceAccount = uppercase(event_data -> SubjectUserName),
        targetAccount = uppercase(event_data -> TargetUserName),
        logonId = event_data -> SubjectLogonId,
        destinationHostname = host_name,
        detail = coalesce(event_data -> ServiceName, event_data -> TaskName, event_data -> MemberName, event_data -> TargetUserName, event_data -> AuditPolicyChanges)
| filter sourceAccount ~= "^TENS" or sourceAccount = "TENAPP2"
| filter not (event_id = 4738 and targetAccount = sourceAccount)
| alter sign = if(event_id in (4697, 7045), "service installed",
             if(event_id in (4698, 4702), "scheduled task created or updated",
             if(event_id in (4720, 4722, 4724, 4726, 4738), "user account created, enabled, reset or changed",
             if(event_id in (4728, 4732, 4756), "member added to a privileged group",
             if(event_id = 1102, "security log cleared", "audit policy changed")))))
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | fields hn, ip_address, tla, ApplicationName, OwnerRACF, environment) as dst uppercase(destinationHostname) = dst.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationENV = environment
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF, environment
| fields _time, event_id, sign, detail, sourceAccount, targetAccount, logonId, destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV
