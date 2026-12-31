"""Diagnostic tools, designed to run in sequence:

1. connect_and_inventory
2. cost_analyzer
3. security_scanner
4. config_drift_checker
5. migration_readiness_assessor
6. finops_cost_auditor
7. report_generator
"""

from .inventory import connect_and_inventory
from .cost import cost_analyzer
from .security import security_scanner
from .drift import config_drift_checker
from .migration import migration_readiness_assessor
from .finops import finops_cost_auditor
from .report import report_generator

__all__ = [
    "connect_and_inventory",
    "cost_analyzer",
    "security_scanner",
    "config_drift_checker",
    "migration_readiness_assessor",
    "finops_cost_auditor",
    "report_generator",
]
