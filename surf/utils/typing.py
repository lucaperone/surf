from typing import TypedDict

from surf.core.report import SurfReport


class ReportPrediction(TypedDict):
    name: str
    weight: float
    report: SurfReport
