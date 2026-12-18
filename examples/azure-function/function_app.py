"""Azure Functions (Python, v2 programming model): collect EmpowSec evidence on a timer and store it in
SharePoint with the function's managed identity (no Graph secret to keep).

App settings:
    EMPOWSEC_API_KEY                Company API key (csk_...), ideally a Key Vault reference:
                                    @Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/empowsec-api-key/)
    EMPOWSEC_EVIDENCE_DESTINATION   sharepoint://example.sharepoint.com/sites/Compliance/EmpowSec
    EMPOWSEC_EVIDENCE_PERIOD        optional, default last-month
    EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID  only for a user-assigned managed identity (its client ID)

Give the managed identity the Graph application permission Sites.Selected and write access to the one
site (docs/destinations.md).
"""

from __future__ import annotations

import logging
import os
import tempfile

import azure.functions as func

from empowsec_evidence.cli import main

app = func.FunctionApp()

# NCRONTAB with seconds: 06:15:00 UTC on the 2nd of every month.
SCHEDULE = "0 15 6 2 * *"


@app.timer_trigger(schedule=SCHEDULE, arg_name="timer", run_on_startup=False, use_monitor=True)  # type: ignore[untyped-decorator]
def collect_evidence(timer: func.TimerRequest) -> None:
    period = os.environ.get("EMPOWSEC_EVIDENCE_PERIOD", "last-month")
    destination = os.environ["EMPOWSEC_EVIDENCE_DESTINATION"]
    with tempfile.TemporaryDirectory() as folder:
        code = main(["collect", "--period", period, "--output", folder, "--dest", destination])
    if code == 3:
        logging.warning("EmpowSec evidence for %s collected with warnings; see the log above.", period)
    elif code != 0:
        raise RuntimeError(f"EmpowSec evidence collection for {period} failed (exit code {code}).")
