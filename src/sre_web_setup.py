#!/usr/bin/python3
"""The guided set-up of the SRE web site (see ``sreweb.setup``), run by ``scripts/install-web.sh``
with the Python of the system and nothing but its standard library."""
import os
import sys

# run with -I (no environment, no user site): the directory of this file is not on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sreweb.setup.__main__ import main  # noqa: E402

sys.exit(main())
