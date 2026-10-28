// KB SIEM - Windows Tenable Compensating Control (PROD 694 / DEV 767) — follow-on version.
// A Tenable account logging on from a host that is not a Tenable (TEN) asset is the
// trigger it always was; the alert now needs a sign of compromise behind it: the same
// logon session installing a service, creating a scheduled task, changing accounts or
// group membership, clearing the log, or the logon itself being interactive / RDP.
// 30-day PROD baseline (2026-10-26): 0 rows. Same query with 4688 added and the TLA
// filter removed: 1,182 rows in one day, so the logon-id join is live.
dataset = microsoft_windows_raw
// no _collector_type filter: WEF/WEC covers 1.9k hosts, the Cortex Agent 24.5k
| filter event_id = 4624
| alter destinationHostname = host_name,
        sourceWorkstation = event_data -> WorkstationName,
        sourceIP = if(event_data -> IpAddress in ("-", "::1", null, "127.0.0.1"), "127.0.0.1", event_data -> IpAddress),
        TargetUserName = uppercase(event_data -> TargetUserName),
        TargetLogonId = event_data -> TargetLogonId,
        logonType = event_data -> LogonType,
        logonTime = _time
| filter TargetUserName ~= "^TENS" or TargetUserName = "TENAPP2"
| filter sourceIP != "127.0.0.1"
// SOURCE IP ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | fields name, ip_address, tla, ApplicationName, OwnerRACF, OperationalStatus, environment) as src_ip_lu sourceIP = src_ip_lu.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF, sourceStatus = OperationalStatus, sourceENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, OperationalStatus, environment
// DESTINATION HOST ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | fields hn, ip_address, tla, ApplicationName, OwnerRACF, OperationalStatus, environment) as dst_name_lu uppercase(destinationHostname) = dst_name_lu.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationStatus = OperationalStatus, destinationENV = environment
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF, OperationalStatus, environment
// IS THE ACCOUNT A NHID, AND DOES THE SOURCE BELONG TO ITS TLA
| join type = left conflict_strategy = left (dataset = ServiceNow_NHID_List | alter nhid = uppercase(nhid) | fields nhid, TLA) as sa_lu sa_lu.nhid = TargetUserName
| alter NHID_TLA = TLA
| fields - TLA
| alter is_nhid = if(nhid in (null, """"""), "False", "True")
| alter TLA_Match = if(is_nhid = "True" and sourceTLA = NHID_TLA, "True", "False")
| filter TLA_Match = "False"
// WHAT THAT LOGON SESSION DID NEXT ON THE HOST (same host, same logon id)
| join type = left (
    dataset = microsoft_windows_raw
    | filter event_id in (4697, 4698, 4702, 4720, 4722, 4724, 4726, 4728, 4732, 4738, 4756, 1102, 4719)
    | alter f_user = uppercase(event_data -> SubjectUserName), f_target = uppercase(event_data -> TargetUserName),
            f_logonId = event_data -> SubjectLogonId, f_host = host_name, f_time = _time, f_event = event_id,
            f_detail = coalesce(event_data -> ServiceName, event_data -> TaskName, event_data -> MemberName, event_data -> TargetUserName)
    | filter f_user ~= "^TENS" or f_user = "TENAPP2"
    // an account changing its own password (CyberArk rotation on the DCs) is not persistence
    | filter not (f_event = 4738 and f_target = f_user)
    | fields f_host, f_logonId, f_time, f_event, f_detail
  ) as f f.f_host = destinationHostname and f.f_logonId = TargetLogonId
| alter followOnMinutes = timestamp_diff(f_time, logonTime, "MINUTE")
| alter sign = if(f_event != null and followOnMinutes >= 0 and followOnMinutes <= 60,
                  concat("event ", to_string(f_event), " ", coalesce(f_detail, "")),
                  if(logonType in ("2", "7", "10", "11"), concat("interactive logon type ", logonType), null))
| filter sign != null
| fields _time, logonTime, TargetUserName, nhid, NHID_TLA, sourceIP, sourceWorkstation, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV,
         destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV, logonType, TargetLogonId, sign, f_event, f_detail, followOnMinutes
