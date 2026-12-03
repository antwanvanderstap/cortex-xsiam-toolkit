# Tenable account rules: from "logged on from the wrong place" to "did something a scanner never does"

Intake for reworking the Tenable compensating-control rules (PROD 694 Windows, 689 Unix,
690 Cisco ISE; DEV copies 767, 764 and 765) and for three new Windows rules
beside them. Evidence measured on PROD on 2026-10-26 over 30 days unless stated (ISE on
2026-10-27). ESXi (691) is untouched: the source carries no post-logon activity to
correlate. ISE does: TACACS+ accounting logs every command, so 690 gets the same treatment.

## 1. Detection intent

Today's rules fire when a `TENS*` / `TENAPP2` account logs on from a host whose TLA is
not TEN. That is a policy check, not a compromise signal, and in 30 days it produced
197 Windows alerts that are all one thing: Tenable accounts reaching the CYB hosts
`RDC01CYBCPPA12S` and `SDC01CYBCPPA11S`, which the 4648 record shows are the hosts that
use Tenable credentials explicitly as SYSTEM, i.e. credential management. The Unix rule
produced one alert: its own execution error.

The rework keeps the trigger and adds the second half: **the same logon session, within
60 minutes, on the same host, does something a credentialed scan never does.**

## 2. Data availability: what a Tenable account does when it is only a scanner

| Signal | 30-day PROD baseline | Verdict |
|---|---|---|
| 4624 logon type for Tenable accounts | 17.9M logons, every one type 3 (network) | interactive / RDP / unlock = **0**: a person at a keyboard is a sign on its own |
| Persistence event IDs with a Tenable subject (4697, 4698, 4702, 4720-4726, 4728, 4732, 4756, 7045, 1102, 4719) | 0, except 4738 "account changed": 292 events, all the account changing its **own** password on DCs (CyberArk rotation) | zero after excluding self-change |
| Windows processes started under the account (agent telemetry, 23.5k hosts) | exactly 22 distinct images: conhost, cmd, powershell, netstat, tasklist, schtasks, nbtstat, netsh, findstr, auditpol, cvtres, csc, vssadmin, net/net1, ipconfig, Dism/DismHost, arp, wevtutil, VMwareToolboxCmd, manage-bde (+ chcp.com on 4 hosts) | a fixed allowlist; leftovers are patching's `$$DeleteMe…conhost`, `sc config RemoteRegistry` (a Tenable option), an Azure CLI version check |
| Command-line idioms (sc create, schtasks /create, net user /add, reg add Run, psexec, wmic process call create, -enc, DownloadString, IEX, …) | only `Get-CimInstance` (150k), `Get-Service` (333) and `DownloadString` of the Azure instance-metadata endpoint `168.63.129.16` (953) | the three are scanner plugins; everything else = 0 |
| Linux processes under the account (agent telemetry, ~1,075 hosts) | 106 images; `sudo`/`dzdo` use is reads (`cat`, `find`, `grep`, `netstat`); `curl` is the GCP metadata probe | an allowlist is not viable on Linux; a deny-pattern (outbound ssh/scp, user/cron change, authorized_keys, sudoers, reverse-shell idioms, compilers, scanners) baselines at 0 |
| Commands a Tenable account runs on network devices (Cisco ISE TACACS+ accounting, `CmdSet=[ CmdAV=… ]`) | 6.2M accounting records, 1.0M with a command; the vocabulary is `show …` (890k), `enable`/`disable`/`exit`, `verify-config -a`, `dump overview`, `get system status`, `debug`, and the Nessus temp-file clean-up `rmdir bootflash:/tmp/nessus.<n>` / `scp -f bootflash:/<token>` (both mostly FAILURE) | an allowlist of 8 verbs/commands plus two patterns; config-mode, copy, write, reload, account, crypto, acl, logging changes = **0** |
| Commands ISE refused to authorise for a Tenable account (`Device-Administration: Authorization failed`) | 4 in 30 d, all `end` from TENAPP2 against hosts ISE does not know (PAP, "subject not found") | included as a DENIED sign, with `end` allowlisted |
| Tenable sessions on ISE by source | 46 scanner IPs (`10.28.65.0/24`, `10.28.129.0/24`, `10.58.13.0/24`), every one TEN in the hardware list; `TENS01P`/`TENS15P` only ever fail authentication (16k "subject not found") | the source-TLA gate never fires; the command is the only usable signal |
| Explicit-credential use (4648) with a Tenable target | CYB hosts as SYSTEM, ADS domain controllers as the machine account, and the MSSQL service account `DBSAOQD35C` on two DB hosts (database credentialed checks) | all scanner or credential-management plumbing |

Collection facts the current rules get wrong or miss:

- **Rule 694 filters `_collector_type = "XDR Collector"`.** That is the WEF/WEC path and
  covers 1,902 hosts. The Cortex Agent forwards the same 4624s from 24,491 hosts. The rule
  watches about 7 % of the estate. The drafts drop the filter.
- Rule 694's `alert_description` reads `$sourceAccount`, which the query never computes
  (it computes `TargetUserName`), so every alert says "The account $sourceAccount …".
- The logon-id join is proven: the same join with 4688 added and the TLA filter removed
  returns 1,182 rows in one day.
- Collection of the persistence IDs is broad: 4698 on 29k hosts, 7045 on 28.8k, 4697 on
  2.3k, 4720/4732 on thousands, over 7 days.

## 3. The rules

| File | Rule | Trigger | Sign | 30-day baseline |
|---|---|---|---|---|
| `694_windows_tenable_followon.xql` | rework of 694 | 4624 for a Tenable account from a non-TEN source (today's logic) | same host + same logon id, within 60 min: service, task, account, group, log-clear, audit-policy event; or the logon type is 2/7/10/11 | 0 |
| `689_unix_tenable_followon.xql` | rework of 689 | sshd Accepted for a Tenable account from a non-TEN source (today's logic, plus `publickey`) | same host within 60 min: deny-pattern process or sudo/dzdo command (agent telemetry) | 0 |
| `690_ise_tenable_followon.xql` | rework of 690 | any TACACS+ accounting or authorisation-denied record for a Tenable account (the source-TLA gate is dropped: 100 % of sessions are from TEN scanners, and a config change from a scanner is still a compromise) | the command is outside the scan vocabulary above | 0 (inverted allowlist: 976k rows, 3,471 devices, enrichment populated) |
| `new_windows_tenable_persistence.xql` | new | any host, any source | persistence / account-manipulation event IDs with a Tenable subject, self password change excluded | 0 |
| `new_windows_tenable_interactive_logon.xql` | new | any host, any source | 4624 type 2, 7, 10 or 11 for a Tenable account | 0 |
| `new_windows_tenable_unusual_process.xql` | new | any host | process outside the 22-image scan profile, or a persistence / lateral idiom in the command line | 0 |

Every query ends in `| fields …` with the columns the mappings below name, so the
mapping audit finds them without a query change.

## 4. Issue output and wrapper

| Setting | 694 / 689 rework | 690 rework | new persistence | new interactive logon | new unusual process |
|---|---|---|---|---|---|
| severity | High (today Medium) | High (today Medium) | High | High | Medium |
| search window / schedule | **130 minutes / hourly** (the logon can be up to 60 min before the follow-on; today 70/hourly would miss half) | 70 min / hourly (unchanged: one record per command, no join across time) | 70 min / hourly | 70 min / hourly | 70 min / hourly |
| suppression (1 h) | TargetUserName (sourceAccount on Unix), destinationHostname, sign | sourceAccount, destinationHostname, sign | sourceAccount, destinationHostname, sign | sourceAccount, destinationHostname, logonType | sourceAccount, destinationHostname, processName |
| ATT&CK | keep T1078.002; add TA0003 T1543.003, T1053.005, T1136.001, T1098; TA0008 T1021.001 | TA0001 T1078; TA0003 T1136.001, T1556.004; TA0005 T1601.001, T1562.001; TA0009 T1602.002 | TA0003 T1543.003, T1053.005, T1136.001, T1098; TA0005 T1070.001 | TA0008 T1021.001; TA0001 T1078.002 | TA0002 T1059; TA0008 T1021 |
| alert description | `The Tenable account $TargetUserName (TLA $NHID_TLA) logged on to $destinationHostname (TLA $destinationTLA) from $sourceHostname / $sourceIP (TLA $sourceTLA) and then: $sign` | `The Tenable account $sourceAccount (TLA $NHID_TLA) ran $sign on network device $destinationHostname ($device_ip) from $sourceHostname / $remote_ip (TLA $sourceTLA)` | `$sourceAccount on $destinationHostname: $sign ($detail)` | `$sourceAccount: $sign on $destinationHostname from $sourceHostname / $sourceIP` | `$sourceAccount on $destinationHostname ran $sign` |

## 5. Field mapping

Keep 694's mappings (they resolve: `sourceaccount=TargetUserName`, `agent_hostname=
sourceHostname`, `action_local_ip=sourceIP`, `action_remote_ip=destinationIP`, the TLA and
hostname pairs). For 689 keep today's six. For the new rules map `sourceaccount=
sourceAccount`, `destinationhostname=destinationHostname`, `destinationip=destinationIP`,
`destinationtla=destinationTLA`, `actor_effective_username=sourceAccount`, and on the
interactive-logon rule `sourcehostname=sourceHostname`, `action_local_ip=sourceIP`.

## 6. Exclusions already in the queries, and why

- 4738 where target = subject: CyberArk rotating the account's own password.
- `$$DeleteMe…conhost.exe`: Windows servicing renames in-use binaries.
- `sc.exe … RemoteRegistry`: Tenable's "enable Remote Registry during scan" option.
- `python.exe` under `\Azure\CLI2\`: `az --version` from a plugin.
- `chcp.com` is on the allowlist (code-page switch by the scan's cmd wrapper).
- `DownloadString` of `168.63.129.16`, `Get-CimInstance`, `Get-Service`: not matched by
  the idiom pattern on purpose.

## 7. Routing

Unchanged for 694 / 689. The new rules are KB SIEM rules and go where 694 goes today.

## 8. Validation

1. Each query ran on PROD for 30 days and returned 0 rows (cost 7 to 80 units each; the
   Unix one joins 30 days of `xdr_data`, which is why it is the dear one).
2. Join liveness for 694: 1,182 rows / day with 4688 added and the TLA filter removed.
   Pipeline liveness for 690: with the allowlist inverted the 30-day run returns the
   scanner's 976k commands on 3,471 devices with source enrichment populated (network
   devices are not in `ServiceNow_All_Hardware_List` by IP, so `destinationTLA` stays
   empty; `NetworkDeviceName` from ISE is the device name).
3. To prove a true positive on DEV: log on to a DEV test host as a `TENS*` test account
   over RDP, then `schtasks /create` once. Expect the interactive-logon rule, the
   persistence rule, the unusual-process rule and (if the source TLA is not TEN) the 694
   rework, each once.

## Apply

**Rules 694 and 690 were applied to PROD on 2026-10-27** on the user's instruction
(backups `~/xsiam/output/correlation_694_default_20261027T085246.json` and
`~/xsiam/output/correlation_690_default_20261027T103636.json`, restorable with
`update_correlation.py --restore`). DEV copies are 767 (Windows), 764 (Unix) and 765 (ISE); the
690 command, run as `echo 690 | python scripts/update_correlation.py
--rule 690 … --commit`, carried `--set-severity SEV_040_HIGH`, `--set-suppression-fields
sourceAccount,destinationHostname,sign --set-suppression-duration '1 hours'`, the ATT&CK
JSON from section 4 and the section-4 description; the search window stayed 70 minutes.
Everything, wrapper included, goes through `update_correlation.py`: `--set-severity`,
`--set-search-window`, `--set-suppression-fields`, `--set-suppression-duration` and
`--set-mitre` were added for this. A PROD commit asks for the rule id on stdin.

```bash
python scripts/update_correlation.py --profile xsiam_dev --rule 767 \
  --set-query-file rule_creator/tenable/694_windows_tenable_followon.xql \
  --set-alert-description 'The Tenable account $TargetUserName (TLA $NHID_TLA) logged on to $destinationHostname (TLA $destinationTLA) from $sourceHostname / $sourceIP (TLA $sourceTLA) and then: $sign' \
  --commit

python scripts/update_correlation.py --profile xsiam_dev --rule 764 \
  --set-query-file rule_creator/tenable/689_unix_tenable_followon.xql \
  --set-alert-description 'The Tenable account $sourceAccount (TLA $NHID_TLA) logged on to $destinationHost (TLA $destinationTLA) from $sourceHostname / $sourceIP (TLA $sourceTLA) and then ran $sign' \
  --commit
```

Add the wrapper to each command as it was done for 694 on PROD:

```bash
  --set-severity SEV_040_HIGH --set-search-window '130 minutes' \
  --set-suppression-fields TargetUserName,destinationHostname,sign --set-suppression-duration '1 hours' \
  --set-mitre '{"TA0001 - Initial Access": ["T1078.002 - Valid Accounts: Domain Accounts"], "TA0003 - Persistence": ["T1543.003 - Create or Modify System Process: Windows Service", "T1053.005 - Scheduled Task/Job: Scheduled Task", "T1136.001 - Create Account: Local Account", "T1098 - Account Manipulation"], "TA0008 - Lateral Movement": ["T1021.001 - Remote Services: Remote Desktop Protocol"], "TA0005 - Defense Evasion": ["T1070.001 - Indicator Removal on Host: Clear Windows Event Logs"]}'
```

(for the Unix rule the suppression fields are `sourceAccount,destinationHost,sign`).
Create the three new rules in the console from the `new_*.xql` files with the section-4
wrapper. After each PROD change, `make rule-compare`.

## 694 reverted to the plain control (2026-10-28)

On the user's instruction PROD 694 was replaced with `694_windows_tenable_plain.xql`: a
Tenable NHID logging on to a Windows host from a source whose hardware-list TLA is not
TEN, with no follow-on join and no NHID-list join (the list holds up to 8 rows per
account, TENAPP2 under ACI/CSE/PAN, which multiplied rows and broke the TLA match).
Two known non-scanner sources are excluded in the query: the CyberArk CPM hosts
`RDC01CYBCPPA12S` / `RDC01CYBCPPA03S` (TLA CYB, rotating the Tenable passwords on the
domain controllers) and `10.16.254.36` / `10.17.254.47`, which front the ADS domain
controllers for every service account on the estate and have no CMDB row. 7-day PROD
baseline: 0 rows with the exclusions, exactly those 11 source/account pairs without.
Wrapper: Medium, 70 minutes / hourly, suppression `TargetUserName, sourceIP,
destinationHostname` for 1 hour, ATT&CK T1078.002 only. Backup
`~/xsiam/output/correlation_694_default_20261028T161006.json`. DEV 767 still carries the
follow-on version. The "did something a scanner never does" signal now belongs to the
three `new_*.xql` rules, which need no source gate.

## Open questions

- 694 and 689 still require the source-TLA mismatch *and* a sign; 690 requires the sign
  only. The Windows persistence baseline is 0 from any source, so dropping the gate on 694
  (one `filter TLA_Match = "False"` line) would cost nothing and would catch a compromised
  scanner. Decide before 689 goes in.
- The NHID list now holds TENAPP2 (under CSE, ACI and PAN, four rows) and TENS01P/TENS15P
  (TEN, several rows each). The old 690 join multiplied each record by the row count; the
  rework collapses the lookup to one row per account and keeps `NHID_TLA = "TEN"`.

- The 10.58.13.0/24 `RDCTENABPA*` scanners are TEN in the hardware list, so they pass the
  TLA match; the Unix query also hard-codes that range as TEN. Confirm it is the full
  scanner estate.
- The 689 error alert ("server error while generating the alert") predates this change;
  the rework replaces the query, so re-check after DEV.
- The hour-long follow-on window is a choice. Attackers who wait longer than an hour
  are caught by the three standalone rules, which have no window.

## Review of all four rules (2026-11-25)

Measured on PROD over 7 and 30 days. Nothing was written to a tenant. The proposed
queries are in this folder; `apply_2026-11-25.sh` is a dry run of all four changes unless
called with `--commit` (`PROFILE=xsiam_dev` uses the DEV ids 764/765/766/767).

| Rule | What is wrong today | Proposed | 30-day baseline of the proposal |
|---|---|---|---|
| 690 Cisco ISE | Raising false alerts since 2026-11-17: 124 in 8 days. The scan started logging on to four Linux-based devices (`adclab55a11`, `adclab55a12`, `adcwan55081`, `rdcwan55081`) and runs `enable-pam`, `disable-pam`, `bash -c 'cat /tmp/nessus.<n>'`, `rmdir /tmp/nessus.<n>` and a `satadm` probe there, none of which is in the scan vocabulary. Each temp-file number is a new `sign`, so suppression never groups them. `destinationhostname` is not mapped and `destinationtla` carries the constant `TEN`. | `690_ise_tenable_followon.xql`: the five command shapes added to the vocabulary; suppression on `signKey` (the command with numbers removed); the two mappings fixed. | 0 |
| 689 Unix | Blind to exactly the case it exists for. `sourceTLA = if(...)` is written as a filter, so a logon from an address the hardware list does not know is dropped. Only `keyboard-interactive` is read: 51k of the account's 69k logons in 7 days are `password`. The alert text names the source as the resource accessed. | `689_unix_tenable_plain.xql`: the Windows rule's logic for sshd. | 8 alerts, all on 2026-11-18: `TENS01P` from `10.241.129.7`, `.8` and `10.243.129.26`, `.27` on four GCP hosts (`GCPMIRAPPA01X`, `GCPKMXAPPA01X`, `GCPDGZSDPA01X`, `GCPDGZSDTA01X`). The addresses are not in the hardware list. |
| 691 ESXi | Cannot fire. No Tenable account exists on the hosts: `TENAPP2` is refused as an illegal user about 200 times a week, and the scan logs on as `root` through the host API. The account test is also written as `= """TENS*"""`. | `691_esxi_tenable_plain.xql`: `root` (or a Tenable account) accepted from a source that is not TEN, CYB or VMW. | 0. Root came only from 7 TEN scanners, 2 CYB hosts and 1 VMW management server. |
| 694 Windows | Working: 4.6M Tenable logons in 7 days, all from TEN, CYB or the two excluded addresses. The hardware list holds a second, nameless row without a TLA for some addresses, which would turn a scanner into an unlisted source if it happened to one. 375 alerts from the old logic are still open. | `694_windows_tenable_plain.xql`: lookups collapsed to one row per address; nothing else. | 0 |

Open before any of them leaves test:

- Who owns `10.241.129.7`, `.8` and `10.243.129.26`, `.27`. If they are Tenable's GCP
  scanners they belong in the hardware list as TEN; until then 689 alerts on each scan.
- Whether `root` is the intended ESXi scan credential. If the control is meant to cover
  only named Tenable accounts, 691 has nothing to watch and should be disabled instead.
- The 375 open 694 alerts (360 under investigation, 15 new) predate the
  2026-10-28 query and all describe the CyberArk hosts; close them in bulk.
- All four still alert as `KB SIEM TEST - …`, and none of the live names is in
  `Key-CSDA-AlertTagging`.
