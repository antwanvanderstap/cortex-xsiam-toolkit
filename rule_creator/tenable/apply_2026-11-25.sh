#!/bin/sh
# The four Tenable rule fixes proposed on 2026-11-25 (see README.md, last section).
# A dry run unless called with --commit:  sh rule_creator/tenable/apply_2026-11-25.sh [--commit]
# PROFILE=default (PROD: 689 690 691 694) or PROFILE=xsiam_dev with the DEV ids (764 765 766 767).
set -e
PROFILE="${PROFILE:-default}"
if [ "$PROFILE" = "default" ]; then UNIX=689 ISE=690 ESXI=691 WIN=694; else UNIX=764 ISE=765 ESXI=766 WIN=767; fi
HERE="$(dirname "$0")"
edit() { id="$1"; shift; echo "$id" | python scripts/update_correlation.py --profile "$PROFILE" --rule "$id" "$@" $COMMIT; }
COMMIT="$1"

edit "$ISE" --set-query-file "$HERE/690_ise_tenable_followon.xql" \
  --set-suppression-fields sourceAccount,destinationHostname,signKey --set-suppression-duration '1 hours' \
  --set-mapping destinationhostname=destinationHostname --set-mapping destinationtla=destinationTLA

edit "$UNIX" --set-query-file "$HERE/689_unix_tenable_plain.xql" \
  --set-description 'A Tenable service account logged on to a Unix host from a source that is not a Tenable scanner' \
  --set-alert-description 'The Tenable account $sourceAccount logged on to $destinationHost (TLA $destinationTLA) from $sourceHostname / $sourceIP (TLA $sourceTLA), which is not a Tenable scanner'

edit "$ESXI" --set-query-file "$HERE/691_esxi_tenable_plain.xql" \
  --set-description 'The credential Tenable scans ESXi with (root), or a Tenable service account, logged on to an ESXi host from a source that is not a Tenable scanner, CyberArk or VMware management' \
  --set-alert-description 'The account $sourceUser logged on to ESXi host $destinationHostname (TLA $destinationTLA) over $logonMethod from $sourceHostname / $sourceIP (TLA $sourceTLA), which is not a Tenable scanner, CyberArk or VMware management'

edit "$WIN" --set-query-file "$HERE/694_windows_tenable_plain.xql"
