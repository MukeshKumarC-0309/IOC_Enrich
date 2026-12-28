"""Recommendation lookup — situation -> analyst instruction string.

Implements DESIGN §5 / §10.E: a deterministic lookup over the *situation*,
evaluated as **ordered guard clauses** (most-authoritative first) so the error
case is branched on as a distinct precondition and a ``null`` verdict/
confidence never reaches the confidence lookup at the bottom.

Guard order (DESIGN §10.E):
    status == "error"  ->  urlhaus_override  ->  single_source  ->  confidence

The recommendation is the analyst *instruction*; it names data only when that
data changes the instruction (so the single-source row names its lone source,
but the override rows stay silent on voters — those are already in the
`sources` block).
"""
from __future__ import annotations

from .aggregate import HIGH, LOW, MEDIUM, STATUS_ERROR, AggregationResult

REC_ERROR = "Insufficient data — sources unavailable; retry or investigate manually"
REC_OVERRIDE_NO_VOTERS = (
    "Malicious per URLhaus blocklist; reputation sources unavailable — "
    "verdict rests on blocklist alone"
)
REC_OVERRIDE_WITH_VOTERS = "Confirmed malicious — listed on URLhaus blocklist"
REC_SINGLE_SOURCE = "Single-source signal ({source} only) — corroborate before escalation"
REC_HIGH = "Consistent signal across sources"
REC_MEDIUM = "Partial signal — review before escalation"
REC_LOW = "Sources disagree — manual review required before action"

_SOURCE_NAMES = {"abuseipdb": "AbuseIPDB", "virustotal": "VirusTotal"}


def recommend(agg: AggregationResult) -> str:
    """Return the analyst recommendation string for an aggregated result."""
    if agg.status == STATUS_ERROR:
        return REC_ERROR

    if agg.urlhaus_override:
        if _voter_count(agg) == 0:
            return REC_OVERRIDE_NO_VOTERS
        return REC_OVERRIDE_WITH_VOTERS

    if agg.single_source:
        return REC_SINGLE_SOURCE.format(source=_single_source_name(agg))

    return {HIGH: REC_HIGH, MEDIUM: REC_MEDIUM, LOW: REC_LOW}[agg.confidence]


def _voter_count(agg: AggregationResult) -> int:
    """Number of voting sources that produced a verdict (0, 1, or 2)."""
    return sum(
        v is not None for v in (agg.abuseipdb_verdict, agg.virustotal_verdict)
    )


def _single_source_name(agg: AggregationResult) -> str:
    """Human-readable name of the lone voter (single_source case)."""
    source = "abuseipdb" if agg.abuseipdb_verdict is not None else "virustotal"
    return _SOURCE_NAMES[source]
