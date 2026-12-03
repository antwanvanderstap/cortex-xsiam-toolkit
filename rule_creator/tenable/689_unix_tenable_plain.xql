// KB SIEM - Unix Tenable Compensating Control (PROD 689 / DEV 764) — plain version.
// Fires when sshd accepts a Tenable NHID (TENS* / TENAPP2) from a source that is not a
// Tenable scanner: the source address's TLA in the hardware list is not TEN. Same control
// as the Windows rule (694).
// What changed from the query deployed until 2026-11:
//  * "sourceTLA = if(...)" was written as a filter, so every logon from an address with
//    no hardware-list row was dropped: the rule could only see sources the CMDB knows.
//  * only "Accepted keyboard-interactive" was read; 73 % of the account's logons are
//    "Accepted password" (51k of 69k in 7 days), and publickey was not read at all.
//  * the account test was "contains TENS"; it is anchored now.
//  * no NHID-list join: the account pattern is the NHID test, and the list holds several
//    rows per account, which multiplies rows.
//  * the 10.28.0.0/16 hard-code is gone: every scanner address seen (48 in 7 days, in
//    10.28.65.0/24, 10.28.129.0/24 and 10.58.13.0/24) is TEN in the hardware list.
datamodel dataset in (linux_linux_raw, oracle_linux_raw)
| filter xdm.event.description contains "Accepted keyboard-interactive" or xdm.event.description contains "Accepted password" or xdm.event.description contains "Accepted publickey"
| alter sourceAccount = uppercase(arrayindex(regextract(xdm.event.description, "for\s([\w]+)"), 0)),
        sourceIP = arrayindex(regextract(xdm.event.description, "from\s([0-9\.]+)"), 0),
        destinationHost = uppercase(arrayindex(split(xdm.target.host.hostname, "."), 0)),
        logonMethod = arrayindex(regextract(xdm.event.description, "Accepted\s(\S+)"), 0)
| filter sourceAccount ~= "^TENS" or sourceAccount = "TENAPP2"
| filter sourceIP not in (null, "", "127.0.0.1")
// SOURCE IP ENRICHMENT, one row per address
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | filter ip_address not in (null, "") | comp max(name) as name, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by ip_address) as src_ip_lu sourceIP = src_ip_lu.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF, sourceENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, environment
// NOT A TENABLE SCANNER; an unlisted source counts
| filter sourceTLA in (null, "") or sourceTLA != "TEN"
// DESTINATION HOST ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | filter hn not in (null, "") | comp max(ip_address) as ip_address, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by hn) as dst_name_lu destinationHost = dst_name_lu.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationENV = environment
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF, environment
| fields _time, sourceAccount, sourceIP, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV,
         destinationHost, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV, logonMethod
