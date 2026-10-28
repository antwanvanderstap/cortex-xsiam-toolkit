// KB SIEM - Unix Tenable Compensating Control (PROD 689 / DEV 764) — follow-on version.
// Trigger as today: sshd accepts a Tenable account from a source that is not a Tenable
// asset. Alert only when, within 60 minutes on that host, the account runs something a
// credentialed scan never runs: an outbound ssh/scp, a user or cron change, an
// authorized_keys or sudoers edit, a reverse shell idiom, a compiler, a scanner.
// 30-day PROD baseline (2026-10-26): 0 rows. The scan's own sudo/dzdo use is reads
// (cat, find, grep, netstat) and is not in the pattern.
datamodel = xdm
dataset in (linux_linux_raw, oracle_linux_raw)
| filter xdm.event.description contains "Accepted keyboard-interactive" or xdm.event.description contains "Accepted password" or xdm.event.description contains "Accepted publickey"
| alter sourceAccount = uppercase(arrayindex(regextract(xdm.event.description, "for\s([\w]+)"), 0)),
        sourceIP = arrayindex(regextract(xdm.event.description, "from\s([0-9\.]+)"), 0),
        destinationHost = uppercase(arrayindex(split(xdm.target.host.hostname, "."), 0)),
        logonTime = _time
| filter sourceAccount ~= "^TENS" or sourceAccount = "TENAPP2"
// SOURCE IP LOOKUP
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | fields ip_address, name, OperationalStatus, environment, ApplicationName, TLA, OwnerRACF) as src_hw_lu sourceIP = src_hw_lu.ip_address
| alter sourceHostname = name, sourceStatus = OperationalStatus, sourceENV = environment, sourceAPP = ApplicationName, sourceTLA = TLA, sourceOwner = OwnerRACF
| fields - ip_address, name, OperationalStatus, environment, ApplicationName, TLA, OwnerRACF
// DESTINATION HOSTNAME LOOKUP
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | fields hn, ip_address, OperationalStatus, environment, ApplicationName, TLA, OwnerRACF) as dst_hw_lu destinationHost = dst_hw_lu.hn
| alter destinationIP = ip_address, destinationStatus = OperationalStatus, destinationENV = environment, destinationApp = ApplicationName, destinationTLA = TLA, destinationOwner = OwnerRACF
| fields - hn, ip_address, OperationalStatus, environment, ApplicationName, TLA, OwnerRACF
// scanner subnets that are not in the hardware list
| alter sourceTLA = if(sourceIP incidr "10.28.0.0/16" or sourceIP incidr "10.58.13.0/24", "TEN", sourceTLA)
| join type = left conflict_strategy = left (dataset = ServiceNow_NHID_List | alter nhid = uppercase(nhid) | fields nhid, TLA) as sa_lu sa_lu.nhid = sourceAccount
| alter NHID_TLA = TLA
| fields - TLA
| alter is_nhid = if(nhid in (null, """"""), "False", "True")
| alter TLA_Match = if(is_nhid = "True" and sourceTLA = NHID_TLA, "True", "False")
| filter TLA_Match = "False"
// WHAT THE ACCOUNT RAN ON THAT HOST AFTERWARDS (agent telemetry)
| join type = inner (
    dataset = xdr_data
    | filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START and agent_os_type = ENUM.AGENT_OS_LINUX
    | alter f_user = uppercase(actor_effective_username), f_host = uppercase(arrayindex(split(agent_hostname, "."), 0)), f_time = _time,
            f_process = action_process_image_name, f_cmd = action_process_image_command_line
    | filter f_user ~= "TENS|TENAPP2"
    | filter f_process in ("ssh", "scp", "sftp", "nc", "ncat", "socat", "wget", "useradd", "usermod", "userdel", "chpasswd", "crontab", "at", "nohup", "setsid", "chattr", "ssh-keygen", "visudo", "iptables", "nft", "tcpdump", "nmap", "gcc", "make", "kubectl", "python", "python2", "python3")
          or (f_process in ("sudo", "dzdo", "su", "bash", "sh") and lowercase(f_cmd) ~= "useradd|usermod|chpasswd|passwd\s+\w|crontab|systemctl\s+(enable|start)|authorized_keys|/etc/sudoers|visudo|\bssh\s|\bscp\s|\bnc\s|\bwget\s|bash\s+-i|/dev/tcp|base64\s+-d|chmod\s+[0-7]*[1357]|\.ssh/")
    | fields f_host, f_time, f_process, f_cmd
  ) as f f.f_host = destinationHost
| alter followOnMinutes = timestamp_diff(f_time, logonTime, "MINUTE")
| filter followOnMinutes >= 0 and followOnMinutes <= 60
| alter sign = concat(f_process, ": ", coalesce(f_cmd, ""))
| fields _time, logonTime, sourceAccount, nhid, NHID_TLA, sourceIP, sourceHostname, sourceTLA, sourceAPP, sourceOwner, sourceENV,
         destinationHost, destinationIP, destinationTLA, destinationApp, destinationOwner, destinationENV, sign, f_process, f_cmd, followOnMinutes
