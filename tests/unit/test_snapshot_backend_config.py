"""core.snapshot.backend: only the implemented backend passes config validation."""
import pytest
from pydantic import ValidationError

from penguin.penguin_config import structure


def test_unimplemented_file_backend_is_rejected():
    with pytest.raises(ValidationError, match="snapshot.backend\n.*should be 'internal'"):
        structure.Core(version=2, snapshot={"backend": "file", "save_at": "manual"})


@pytest.mark.parametrize("snapshot", [{"save_at": "manual"}, {"backend": "internal", "save_at": "manual"}])
def test_internal_backend_is_the_default(snapshot):
    core = structure.Core(version=2, snapshot=snapshot)
    assert core.snapshot.backend == "internal"
