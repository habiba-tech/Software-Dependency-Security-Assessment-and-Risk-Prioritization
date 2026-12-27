"""Approved Phase 1 constants (S0 foundation).

This module records approved constants only; no scoring logic is implemented in S0.
"""

MAL_UPLIFT = 40
CONTEXT_UPLIFT_MAX = 10
CONTEXT_UPLIFT_MAX_DEPTH = 15  # SA4 sensitivity only
SEVERITY_MAX = 10

W_DIRECT = 3.0
W_TRANSITIVE = 1.0
W_DEP_UNKNOWN = 1.5

W_PRODUCTION = 2.0
W_DEVELOPMENT = 0.5
W_OPTIONAL = 0.5
W_ENV_UNKNOWN = 1.0

SEVERITY_UNKNOWN_PLACEHOLDER = 2.0

RISK_THRESHOLDS = {
    "critical_min": 80.0,
    "high_min": 60.0,
    "medium_min": 35.0,
    "low_min": 1.0,
    "none": 0.0,
}

SUPPORTED_LOCKFILE_VERSIONS = {2, 3}
