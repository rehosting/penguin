"""
Which programs in the firmware can't start, because a shared library they need
or their loader is missing. See penguin.missing_libraries for the rules.
"""

from penguin.init_plugin import InitPlugin, cached_analysis
from penguin.missing_libraries import check_filesystem, summary_line


class MissingLibraries(InitPlugin):
    """
    Lists what no program can find: ``cant_start``, and ``maybe`` if something
    in the firmware hints that it is there at run time.
    """

    @cached_analysis
    def result(self) -> dict:
        found = check_filesystem(str(self.ctx.extracted_fs), [e.rel for e in self.ctx.file_index.entries])
        if line := summary_line(found):
            self.logger.warning(f"{line}. See static/MissingLibraries.yaml")
        return found

    def static_result(self) -> dict:
        return self.result
