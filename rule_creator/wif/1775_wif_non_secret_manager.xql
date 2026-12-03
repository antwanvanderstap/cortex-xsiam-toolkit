/*
RITM1271089
CSCD-1905
KB SIEM - WIF Account Acquisition Anomaly
Objective: Detects the CyberArk Secrets Hub WIF identity calling any GCP service other than Secret Manager, regardless of which service account is impersonated.
*/
dataset = cloud_audit_logs
//filtering on google API logs to ensure proper parsing
| filter log_name contains "google"
| alter principalEmail = json_extract_scalar(raw_log, "$.protoPayload.authenticationInfo.principalEmail")
//the WIF principal is logged as the delegating identity of the service account, not as the top-level subject
| alter wifSubject = json_extract_scalar(raw_log, "$.protoPayload.authenticationInfo.serviceAccountDelegationInfo[0].principalSubject")
| alter serviceName = json_extract_scalar(raw_log, "$.protoPayload.serviceName")
| alter methodName = json_extract_scalar(raw_log, "$.protoPayload.methodName")
// Detection of prohibited activity
| filter wifSubject = "principal://iam.googleapis.com/projects/541929699021/locations/global/workloadIdentityPools/cyberark-secretshub/subject/CyberArkSecretsHub-DelegatorRole/ea656f15-db14-4d0e-abc3-4dae86183f63-541929699021" and serviceName != "secretmanager.googleapis.com"
| fields _time, principalEmail, wifSubject, serviceName, methodName, caller_ip, identity_name, project
