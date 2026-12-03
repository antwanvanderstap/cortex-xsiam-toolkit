// KB SIEM - Cisco ISE Tenable Compensating Control (PROD 690) — follow-on version.
// TACACS+ accounting on ISE records every command a Tenable account runs on a network
// device, and ISE logs the commands it refuses to authorise. In 30 days on PROD
// (2026-10-27) the scanner ran exactly this: show ..., enable, disable, exit,
// "verify-config -a", "dump overview", "get system status", "debug", and the Nessus
// temp-file clean-up "rmdir bootflash:/tmp/nessus.<n>" / "scp -f bootflash:/<token>";
// the only refused command was "end" (4 times, TENAPP2 against hosts ISE does not know).
// Anything else under a Tenable account (configure, copy, write, reload, username, crypto,
// ip, no, delete, archive, ...) is the alert. Source/device TLA is carried as context; the
// old source-TLA gate is not the trigger any more, because 100 % of the account's sessions
// come from TEN scanners and a config change from a scanner is still a compromise.
dataset = cisco_ise_raw
| filter _raw_log contains "CmdSet=[" and (_raw_log contains "CISE_TACACS_Accounting" or _raw_log contains "Device-Administration: Authorization failed")
| alter device_ip = arrayindex(regextract(_raw_log, "Device IP Address=([\d\.]+)"), 0),
        destinationHostname = arrayindex(regextract(_raw_log, "NetworkDeviceName=([^,]+)"), 0),
        remote_ip = arrayindex(regextract(_raw_log, "Remote-Address=([\d\.]+)"), 0),
        sourceAccount = uppercase(arrayindex(regextract(_raw_log, "User=([\w\d]+)"), 0)),
        privilege = arrayindex(regextract(_raw_log, "Privilege-Level=(\d+)"), 0),
        sessionId = arrayindex(regextract(_raw_log, "AcsSessionID=([^,]+)"), 0),
        command_raw = arrayindex(regextract(_raw_log, "CmdSet=\[\s*CmdAV=(.*?)\s*\]"), 0),
        denied = if(_raw_log contains "Authorization failed", "DENIED", null)
| filter sourceAccount ~= "^TENS" or sourceAccount = "TENAPP2"
| alter commandStatus = coalesce(denied, arrayindex(regextract(command_raw, "\((SUCCESS|FAILURE)\)\s*$"), 0))
| alter command = trim(replace(replace(replace(replace(replace(command_raw, "(SUCCESS)", ""), "(FAILURE)", ""), "CmdArgAV=", ""), "<cr>", ""), "  ", " "))
| filter command not in (null, "")
| alter verb = lowercase(arrayindex(split(command, " "), 0))
// WHAT A CREDENTIALED SCAN RUNS ON A NETWORK DEVICE, AND NOTHING ELSE
| filter not (verb in ("show", "enable", "disable")
              or lowercase(command) in ("exit", "debug", "verify-config -a", "dump overview", "get system status")
              or command ~= "^rmdir (bootflash:)?/tmp/nessus\.\d+$"
              or command ~= "^scp -f bootflash:/[A-Za-z0-9_\-]+$"
              or (command = "end" and commandStatus = "DENIED")
              // Since 2026-11-17 the scan also logs on to four Linux-based devices
              // (adclab55a11/12, adcwan55081, rdcwan55081) and runs the Unix plugin set there:
              // 469 records in 8 days, every one from a TEN scanner at privilege 0.
              or lowercase(command) in ("enable-pam", "disable-pam")
              or command ~= "^bash -c 'cat /tmp/nessus\.\d+'$"
              or command ~= "^bash -c 'if \[ -f /opt/sun/xvmoc/bin/satadm")
| alter sign = concat("command '", command, "' at privilege ", coalesce(privilege, "?"), if(commandStatus != null, concat(" (", commandStatus, ")"), ""))
// suppression key: the command with run-specific numbers removed, so one command repeated
// with a new temp-file number each time is one alert an hour and not one per run
| alter signKey = replex(command, "\d{4,}", "N")
// SOURCE (THE SCANNER, OR WHATEVER IS HOLDING THE CREDENTIAL) ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | filter ip_address not in (null, "") | comp max(name) as name, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by ip_address) as src_ip_lu remote_ip = src_ip_lu.ip_address
| alter sourceHostname = name, sourceTLA = tla, sourceAPP = ApplicationName, sourceOwner = OwnerRACF, sourceENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, environment
// DESTINATION (THE NETWORK DEVICE) ENRICHMENT
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | filter ip_address not in (null, "") | comp max(name) as name, max(tla) as tla, max(ApplicationName) as ApplicationName, max(OwnerRACF) as OwnerRACF, max(environment) as environment by ip_address) as dst_ip_lu device_ip = dst_ip_lu.ip_address
| alter destinationIP = device_ip, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF, destinationENV = environment
| fields - name, ip_address, tla, ApplicationName, OwnerRACF, environment
// IS THE ACCOUNT A NHID (context only). The NHID list holds TENAPP2 under CSE/ACI/PAN and
// TENS15P under TEN and CAG, several rows each, so the TLA is fixed to TEN here and the
// lookup is collapsed to one row per account to keep the join from multiplying alerts.
| join type = left conflict_strategy = left (dataset = ServiceNow_NHID_List | alter nhid = uppercase(nhid) | comp count() as nhid_rows by nhid) as sa_lu sa_lu.nhid = sourceAccount
| alter NHID_TLA = "TEN"
| alter is_nhid = if(nhid in (null, """"""), "False", "True")
| alter TLA_Match = if(sourceTLA = NHID_TLA, "True", "False")
| fields _time, sourceAccount, nhid, NHID_TLA, is_nhid, remote_ip, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV, TLA_Match,
         destinationHostname, device_ip, destinationIP, destinationTLA, destinationAPP, destinationOwner, destinationENV, privilege, sessionId, verb, command, commandStatus, sign, signKey
