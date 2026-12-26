from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Optional

from .models import ISPBaseline, VerificationReport


class WAIStorage:
    """
    Pure ephemeral RAM-only session store (zero disk persistence!).
    Stores ONLY the active session's 'without VPN' baseline and 'with/without VPN' runs
    in memory — automatically wiped clean whenever the app restarts or reboots.
    """

    def __init__(self, data_dir: Optional[Path] = None, max_reports: int = 50) -> None:
        # data_dir kept as an optional no-op parameter for API compatibility; nothing is written to disk.
        self._max_reports = max_reports
        self._reports: OrderedDict[str, VerificationReport] = OrderedDict()
        self._baseline: Optional[ISPBaseline] = None

    def save_report(self, report: VerificationReport) -> None:
        self._reports[report.report_id] = report
        self._reports.move_to_end(report.report_id)
        while len(self._reports) > self._max_reports:
            self._reports.popitem(last=False)

    def list_reports(self, limit: int = 30, machine_label: Optional[str] = None) -> list[dict[str, Any]]:
        items = list(reversed(self._reports.values()))
        if machine_label:
            items = [r for r in items if r.machine_label == machine_label]
        out: list[dict[str, Any]] = []
        for r in items[:limit]:
            out.append(
                {
                    "report_id": r.report_id,
                    "created_at": r.created_at,
                    "mode": r.mode,
                    "machine_label": r.machine_label,
                    "device_type": r.device_type,
                    "overall_verdict": r.overall_verdict.value,
                    "overall_conf": r.overall_confidence.value,
                    "authenticity_score": r.authenticity_score,
                    "score_grade": r.score_grade,
                    "primary_ipv4": r.primary_ipv4,
                    "primary_ipv6": r.primary_ipv6,
                    "country_code": r.ipv4_intel.country_code if r.ipv4_intel else None,
                    "asn": r.ipv4_intel.asn if r.ipv4_intel else None,
                    "evidence_sha256": r.evidence_sha256,
                }
            )
        return out

    def get_report(self, report_id: str) -> Optional[VerificationReport]:
        return self._reports.get(report_id)

    def load_baseline(self) -> Optional[ISPBaseline]:
        return self._baseline

    def save_baseline(self, baseline: ISPBaseline) -> None:
        self._baseline = baseline

    def clear_baseline(self) -> bool:
        existed = self._baseline is not None
        self._baseline = None
        return existed

    def clear_all(self) -> None:
        self._reports.clear()
        self._baseline = None
