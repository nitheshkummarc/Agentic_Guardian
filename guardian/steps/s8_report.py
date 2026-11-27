"""s8 report: report.json and report.html from the run's step files; always runs (D31)."""

from guardian.core import pipeline, workspace
from guardian.core.models import S8Result
from guardian.core.report import build, write


def report(run: workspace.Run) -> S8Result:
    """Build and write the report, then steps/s8.json and the s8 status in run.json."""
    res = S8Result(status="ok", files=write(run, build(run)))
    run.write_step("s8", res)
    pipeline.record_status(run, "s8", res.status)
    return res
