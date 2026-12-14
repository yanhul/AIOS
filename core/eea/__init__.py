"""F7 External Execution Attestation (EEA), design: docs/F7_EXTERNAL_EXECUTION_ATTESTATION.md (PR #197).

Status set is ATTESTED / BLOCKED / UNKNOWN. There is no PASS anywhere in this package.
The OS sandbox launcher (section 5) is NOT implemented: the Supervisor never runs candidate code
and can only return UNKNOWN or BLOCKED.
"""
ATTESTED = "ATTESTED"
BLOCKED = "BLOCKED"
UNKNOWN = "UNKNOWN"
STATUSES = frozenset({ATTESTED, BLOCKED, UNKNOWN})
SCHEMA = "aios.eea/v1"
SIGNING_DOMAIN = b"aios.eea/v1\x00"
PRODUCTION_ENVIRONMENT = "eea-production"
