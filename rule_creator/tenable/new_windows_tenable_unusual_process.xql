// NEW: KB SIEM - Tenable Account Unusual Process (Windows, agent telemetry).
// Over 30 days on 23.5k Windows hosts a credentialed Tenable scan starts exactly 22
// distinct images (the allowlist below). Anything else under the account, or a
// persistence / lateral-movement idiom in a command line, is not the scanner.
// 30-day PROD baseline (2026-10-26): 0 rows after the three documented exclusions.
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START and agent_os_type = ENUM.AGENT_OS_WINDOWS
| alter sourceAccount = uppercase(actor_effective_username), destinationHostname = agent_hostname, processName = action_process_image_name,
        processPath = action_process_image_path, commandLine = action_process_image_command_line, parentProcess = actor_process_image_name, parentCommandLine = actor_process_command_line
| filter sourceAccount ~= "TENS|TENAPP2"
| filter processName not in ("conhost.exe", "cmd.exe", "powershell.exe", "NETSTAT.EXE", "tasklist.exe", "schtasks.exe", "nbtstat.exe", "netsh.exe", "findstr.exe", "auditpol.exe", "cvtres.exe", "csc.exe", "vssadmin.exe", "net1.exe", "net.exe", "ipconfig.exe", "Dism.exe", "DismHost.exe", "ARP.EXE", "wevtutil.exe", "VMwareToolboxCmd.exe", "manage-bde.exe", "chcp.com")
      or lowercase(commandLine) ~= "schtasks.*/create|\bsc(\.exe)?\s+create|net1?\s+user\s.*/add|net1?\s+localgroup\s.*/add|reg(\.exe)?\s+add\s.*\\run|new-service|new-scheduledtask|register-scheduledtask|invoke-command|enter-pssession|new-pssession|psexec|wmic\s.*process\s+call\s+create|winrs|mstsc|runas|certutil.*(urlcache|decode)|bitsadmin|mshta|regsvr32.*/i:|-enc\s|frombase64|invoke-webrequest|iex\s|invoke-expression|downloadfile"
// known benign: patching renames conhost; Tenable toggles RemoteRegistry; an Azure CLI version check
| filter processName not contains "$$DeleteMe"
| filter not (processName = "sc.exe" and commandLine contains "RemoteRegistry")
| filter not (processName = "python.exe" and processPath contains "\Azure\CLI2\")
| alter sign = concat(processName, ": ", coalesce(commandLine, ""))
| join type = left conflict_strategy = left (dataset = ServiceNow_All_Hardware_List | alter hn = uppercase(name) | fields hn, ip_address, tla, ApplicationName, OwnerRACF) as dst uppercase(destinationHostname) = dst.hn
| alter destinationIP = ip_address, destinationTLA = tla, destinationAPP = ApplicationName, destinationOwner = OwnerRACF
| fields - hn, ip_address, tla, ApplicationName, OwnerRACF
| fields _time, sign, sourceAccount, processName, processPath, commandLine, parentProcess, parentCommandLine, destinationHostname, destinationIP, destinationTLA, destinationAPP, destinationOwner, agent_id, action_process_instance_id, causality_actor_process_image_name
