"""
Collect summary statistics for the filesystem to help identify clusters.
"""

import hashlib

from penguin import getColoredLogger
from penguin.init_plugin import InitPlugin, cached_analysis

logger = getColoredLogger("penguin.init.cluster_collector")


class ClusterCollector(InitPlugin):
    '''
    Collect summary statistics for the filesystem to help identify clusters.
    '''
    @cached_analysis
    def clusters(self) -> dict[str, list[str]]:
        """
        Collect basename and hash of every executable file.

        :return: Dict with lists of files, executables, and hashes.
        """
        # Collect the basename + hash of every executable file in the system
        all_files = set()
        executables = set()
        executable_hashes = set()

        for entry in self.ctx.file_index.entries:
            if entry.is_file:
                all_files.add(entry.name)

            if entry.is_file and entry.executable:
                executables.add(entry.name)

                hash_value = self.compute_file_hash(entry.real)
                if hash_value:
                    executable_hashes.add(hash_value)

        return {
            'files': sorted(all_files),
            'executables': sorted(executables),
            'executable_hashes': sorted(executable_hashes)
        }

    def static_result(self) -> dict[str, list[str]]:
        return self.clusters

    @staticmethod
    def compute_file_hash(file_path: str) -> str | None:
        """
        Compute SHA256 hash of a file.

        :param file_path: Path to file.
        :return: Hex digest string or None on failure.
        """
        try:
            digest = hashlib.sha256()
            with open(file_path, "rb") as f:
                while chunk := f.read(1 << 20):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError as e:
            logger.debug(f"Failed to hash file {file_path}: {e}")
            return None
