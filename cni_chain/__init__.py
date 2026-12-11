"""Deterministic CNI plugin-chain generation-fence validator.

The package models CNI IPAM/route/policy chains, rolling plugin daemons,
delayed cleanup, sandbox readiness barriers, resource ownership, bounded
memory and SLO budgets without touching a real Kubernetes node.
"""

from .acceptance import run_acceptance
from .scenario import CanonicalScenarioResult, run_canonical_scenario

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "run_acceptance",
    "run_canonical_scenario",
    "CanonicalScenarioResult",
]
