#!/usr/bin/env python3
"""Entry point for the Ferun hosted experiment harness.

The harness intentionally uses only the Python standard library.  It never
edits the Ferun crate or any user project: all repositories and worktrees are
created below an explicit ``--root`` directory, and the only allowed mutation
path is the experimental ``dedupe --apply``/``gc --apply`` surface of a pinned
Ferun binary inside those generated worktrees.

Usage:
    python3 tools/experiment/run.py spec
    python3 tools/experiment/run.py windows-refusal --root E:/ferun-experiment --ferun-bin ... --out shard.json
    python3 tools/experiment/run.py smoke --work-dir /tmp/ferun-smoke
    python3 tools/experiment/run.py prepare --root /tmp/ferun-exp
    python3 tools/experiment/run.py run-arm --root /tmp/ferun-exp --arm a
    python3 tools/experiment/run.py all --root /tmp/ferun-exp --ferun-bin ...
    python3 tools/experiment/run.py summarize --root /tmp/ferun-exp
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running directly from a source checkout without installing a package.
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from experiment.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
