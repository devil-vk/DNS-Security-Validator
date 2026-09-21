#!/usr/bin/env python3
"""DNS Security Validator - run the web dashboard.

    python app.py                # opens http://127.0.0.1:8053 in your browser
    python app.py --port 9000 --no-browser

Equivalent to ``dnssec-validator web``.
"""

import sys

from dnssec_validator.cli import main

if __name__ == "__main__":
    sys.exit(main(["web"] + sys.argv[1:]))
