// KB SIEM - ESXi Tenable Compensating Control (PROD 691 / DEV 766) — plain version.
// The query deployed until 2026-11 looked for a TENS* / TENAPP2 logon on ESXi. There is no
// such logon: the Tenable accounts do not exist on the hosts (TENAPP2 is refused as an
// "illegal user" about 200 times a week), and the credentialed scan logs on as root
// through the host API from the TEN scanners. So the credential this control has to watch
// on ESXi is root.
// Fires when an ESXi host accepts root, or a Tenable account should one ever be created,
// from a source that is not a Tenable scanner (TEN), the CyberArk hosts that manage the
// root password (CYB) or the VMware management servers (VMW). 30-day PROD baseline
// (2026-11-25): root came from 7 TEN scanners (291 logons), 2 CYB hosts (406) and 1 VMW
// management server (2), and from nowhere else.
dataset = vmware_esxi_raw
| filter _raw_log contains "Accepted password" or _raw_log contains "Accepted keyboard-interactive" or _raw_log contains "Accepted publickey"
| alter destinationHostname = uppercase(arrayindex(split(arrayindex(regextract(_raw_log, "^<\d+>(?:1 )?\S+\s(\S+)"), 0), "."), 0)),
        sourceUser = uppercase(arrayindex(regextract(_raw_log, "for\s(?:user\s)?([\w\-\.@]+)"), 0)),
        sourceIP = arrayindex(regextract(_raw_log, "from\s([0-9\.]+)"), 0),
        logonMethod = if(_raw_log contains "Hostd[", "host API", "SSH")
| filter sourceUser = "ROOT" or sourceUser ~= "^TENS" or sourceUser = "TENAPP2"
| filter sourceIP not in (null, "", "127.0.0.1")
// SOURCE IP ENRICHMENT, one row per address
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | filter ip_address not in (null, "") | comp max(name) as name, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by ip_address) as src_ip_lu sourceIP = src_ip_lu.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF, sourceENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, environment
// NOT A SCANNER, NOT CYBERARK, NOT VMWARE MANAGEMENT; an unlisted source counts
| filter sourceTLA in (null, "") or sourceTLA not in ("TEN", "CYB", "VMW")
// DESTINATION HOST ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | filter hn not in (null, "") | comp max(ip_address) as ip_address, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by hn) as dst_name_lu destinationHostname = dst_name_lu.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationENV = environment
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF, environment
| fields _time, sourceUser, sourceIP, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV,
         destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV, logonMethod
