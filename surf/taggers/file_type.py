import os

from surf.core.report import SurfReport
from surf.taggers.base import Tagger


class FileTypeTagger(Tagger):
    """Tags warnings with the file type of the affected file."""

    def tag(self, report: SurfReport) -> SurfReport:
        """Adds file type tags to warnings based on the file extension."""
        for warning in report.warnings.values():
            _, ext = os.path.splitext(warning.file)
            if ext:
                warning.tags.append(f"file_type:{ext[1:].lower()}")
        return report
