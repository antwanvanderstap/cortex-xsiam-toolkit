dataset = proofpoint_threat_response_generic_alert_raw 
| filter _alert_data != null
| alter alert_severity = json_extract_scalar(_alert_data, "$.severity")
| alter alert_category = json_extract_scalar(_alert_data, "$.alert_category")
| alter alert_name = json_extract_scalar(_alert_data, "$.alert_name")
// CSCD-2569: text key for suppression; the same for the New and the Open record of one TRAP incident
| alter trap_key = json_extract_scalar(_alert_data, "$.alert_name")
| alter alert_description = json_extract_scalar(_alert_data, "$.alert_description")
| alter ProofPoint_Severity = incident_field_values -> [6].value
| alter alert_type = events -> [0].source
| alter subDisposition = incident_field_values -> [5].value
| alter abuseDisposition = incident_field_values -> [4].value
| alter suspiciousURL =  hosts -> url[0]
| alter emailSubject = events -> [0].emails[1].subject
| alter emailSender = events -> [0].emails[1].sender.email
| alter emailRecipient = events -> [0].emails[1].recipient.email
| alter emailMessageId = events -> [0].emails[1].messageId
| alter tapSubject = events -> [0].emails[0].subject
| alter tapSender = events -> [0].emails[0].sender.email
| alter tapRecipient = events -> [0].emails[0].recipient.email
| alter tapMessageId = events -> [0].emails[0].messageId
| alter class = incident_field_values -> [0].value
// add context to alert_name
| alter alert_name = concat(alert_name + " - " + alert_type)
// RITM RITM1386411
// creating trap_key to reduce duplicates
| alter trap_key = json_extract_scalar(_alert_data, "$.alert_name")
// Create dynamic alert description based on the type of Proofpoint event
| alter alert_description = if (alert_type = "Proofpoint CLEAR" ,ProofPoint_Severity + " - " + alert_type + " - " + " received an email with the SUBJECT: " + emailSubject + " SENDER: " + emailSender + " RECIPIENT: " + emailRecipient + " and determined the abuse disposition to be: " + abuseDisposition + "." + ". Overall score from Proofpoint: " + to_string(score) , alert_description )
| alter alert_description = if (alert_type  = "Smart Search" ,ProofPoint_Severity + " - " + alert_type + " - " + " Smart Search identified " + to_string(event_count) + " event(s) and only quarantined " + to_string(successful_quarantines) + " Successfully. See events and quarantined results fields." + ". Overall score from Proofpoint: " + to_string(score) , alert_description )
| alter alert_description = if (alert_type = "Proofpoint TAP",ProofPoint_Severity + " - " + alert_type + " - " + "Proofpoint TAP identified an email containing " + to_string(event_count) + " occurrences of " + class + " in email with the SUBJECT: " + tapSubject + " -- SENDER: " + tapSender + " RECIPIENT: " + tapRecipient + ". Overall score from Proofpoint: " + to_string(score) ,alert_description)

//Do magic with different events to ensure sender, recipient, and subject are always populated 
| alter sender = coalesce(emailSender,tapSender)
| alter recipient = coalesce(emailRecipient, tapRecipient)
| alter subject = coalesce(emailSubject, tapSubject)
| alter messageId = coalesce(emailMessageId, tapMessageId)

|fields id, event_sources, alert_type, state, team, alert_name, ProofPoint_Severity, alert_description, subDisposition, abuseDisposition, event_count, Subject, Sender, Recipient, messageId, users, score, summary, pending_quarantines, failed_quarantines, successful_quarantines, quarantine_results, _alert_data, events, incident_field_values, hosts, quarantine_results, suspiciousURL , class, *

