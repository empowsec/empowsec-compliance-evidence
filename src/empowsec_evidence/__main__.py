"""``python -m empowsec_evidence``: the same as the ``empowsec-evidence`` command."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
