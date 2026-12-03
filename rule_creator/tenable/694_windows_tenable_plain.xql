// KB SIEM - Windows Tenable Compensating Control (PROD 694 / DEV 767) — plain version.
// Fires when a Tenable NHID (TENS* / TENAPP2) logs on to a Windows host from a source
// that is not a Tenable scanner: the source IP's TLA in the hardware list is not TEN.
// The only other sources seen (7-day PROD baseline, 2026-10-28) are the CyberArk CPM
// hosts rotating the Tenable passwords on the domain controllers (TLA CYB) and two
// addresses that front the ADS domain controllers for every service account on the
// estate (not in the hardware list); both are excluded below. No follow-on join and no
// NHID-list join: the account pattern is the NHID test, and the list holds up to 8 rows
// per account (TENAPP2 under ACI/CSE/PAN), which multiplied rows and broke the match.
// "Did something a scanner never does" lives in the standalone rules beside this one.
dataset = microsoft_windows_raw
// no _collector_type filter: WEF/WEC covers 1.9k hosts, the Cortex Agent 24.5k
| filter event_id = 4624
| alter destinationHostname = host_name,
        sourceWorkstation = event_data -> WorkstationName,
        sourceIP = if(event_data -> IpAddress in ("-", "::1", null, "127.0.0.1"), "127.0.0.1", event_data -> IpAddress),
        TargetUserName = uppercase(event_data -> TargetUserName),
        logonType = event_data -> LogonType
| filter TargetUserName ~= "^TENS" or TargetUserName = "TENAPP2"
| filter sourceIP != "127.0.0.1"
// NAT / load-balancer path in front of the ADS domain controllers (RDC01ADSCPPA0xD,
// ADC01ADSCPPA0xD): hundreds of thousands of service-account logons a week, no CMDB row
| filter sourceIP not in ("10.16.254.36", "10.17.254.47")
// SOURCE IP ENRICHMENT
// one row per address: the hardware list holds a second, nameless row without a TLA for
// some addresses, which would turn a scanner into "unlisted" and double every alert
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | filter ip_address not in (null, "") | comp max(name) as name, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by ip_address) as src_ip_lu sourceIP = src_ip_lu.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF, sourceENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, environment
// NOT A TENABLE SCANNER (TEN) AND NOT THE CYBERARK CPM (CYB); an unlisted source counts
| filter sourceTLA in (null, "") or sourceTLA not in ("TEN", "CYB")
// DESTINATION HOST ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | filter hn not in (null, "") | comp max(ip_address) as ip_address, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by hn) as dst_name_lu uppercase(destinationHostname) = dst_name_lu.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationENV = environment
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF, environment
| fields _time, TargetUserName, sourceIP, sourceWorkstation, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV,
         destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV, logonType
