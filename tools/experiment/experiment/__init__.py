"""Ferun v0.1 hosted experiment harness.

This package is deliberately independent of the Ferun crate.  The experiment
is a measurement tool: it consumes the provisional CLI and audit/report
contracts instead of linking to, or changing, the implementation.
"""

__version__ = "0.1.0"

EXPERIMENT_SCHEMA = "ferun.experiment/v1"
SCHEDULE_SCHEMA = "ferun.experiment.schedule/v1"
SPEC_SCHEMA = "ferun.experiment.runner-spec/v1"
ARTIFACT_SCHEMA = "ferun.experiment.artifact/v1"
AUDIT_SCHEMA = "ferun.audit/v1"
REPORT_SCHEMA = "ferun.report/v1"
