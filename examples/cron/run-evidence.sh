#!/bin/sh
# Collect one period of EmpowSec evidence and copy it to the destination.
#
# Setup (as root):
#   useradd --system --create-home --home-dir /var/lib/empowsec-evidence evidence
#   python3 -m venv /opt/empowsec-evidence/venv
#   /opt/empowsec-evidence/venv/bin/pip install \
#     "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/v0.1.0.tar.gz" \
#     "empowsec-compliance-evidence @ https://github.com/empowsec/empowsec-compliance-evidence/archive/refs/tags/v0.1.0.tar.gz"
#   install -m 0750 -o root -g evidence run-evidence.sh /opt/empowsec-evidence/run-evidence.sh
#   install -m 0640 -o root -g evidence /dev/null /etc/empowsec-evidence.env   # then edit it, see below
#
# /etc/empowsec-evidence.env (readable by root and the evidence group only):
#   EMPOWSEC_API_KEY=csk_...
#   EVIDENCE_DESTINATION=/mnt/audit-share/EmpowSec      (or sharepoint://..., gdrive://..., s3://...)
#   # plus the destination's credentials, for example EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID=...
set -eu

PERIOD="${1:-last-month}"

set -a
. /etc/empowsec-evidence.env
set +a

exec /opt/empowsec-evidence/venv/bin/empowsec-evidence collect \
    --period "$PERIOD" \
    --output /var/lib/empowsec-evidence/runs \
    --dest "$EVIDENCE_DESTINATION"
