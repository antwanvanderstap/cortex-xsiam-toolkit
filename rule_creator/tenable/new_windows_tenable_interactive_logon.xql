// NEW: KB SIEM - Tenable Account Interactive Logon (Windows).
// A credentialed scan is a network logon (type 3) and nothing else: over 30 days on
// PROD every one of 17.9M Tenable logons was type 3. Console (2), unlock (7),
// RDP (10) or cached-interactive (11) means a person is at a keyboard with the
// scanner's credentials. 30-day PROD baseline (2026-10-26): 0 rows.
dataset = microsoft_windows_raw
| filter event_id = 4624
| alter sourceAccount = uppercase(event_data -> TargetUserName),
        logonType = event_data -> LogonType,
        sourceIP = event_data -> IpAddress,
        sourceWorkstation = event_data -> WorkstationName,
        destinationHostname = host_name,
        logonProcess = event_data -> LogonProcessName,
        elevated = event_data -> ElevatedToken
| filter sourceAccount ~= "^TENS" or sourceAccount = "TENAPP2"
| filter logonType in ("2", "7", "10", "11")
| alter sign = concat("interactive logon type ", logonType)
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | fields ip_address, name, tla, ApplicationName, OwnerRACF) as src sourceIP = src.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF
| fields - ip_address, name, tla, ApplicationName, OwnerRACF
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | fields hn, ip_address, tla, ApplicationName, OwnerRACF) as dst uppercase(destinationHostname) = dst.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF
| fields _time, sign, sourceAccount, logonType, logonProcess, elevated, sourceIP, sourceWorkstation, sourceHostname, sourceTLA, sourceAPP, sourceOwner, destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner
