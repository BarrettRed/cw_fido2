import io
import uuid
from unittest.mock import patch

import pytest

from app import cli
from tests.support.test_ca import TestCA

pytestmark = pytest.mark.unit


def test_bootstrap_reads_attestation_root() -> None:
    model = uuid.uuid4()
    pem = TestCA("Vendor").root_pem
    with patch.object(cli, "cmd_bootstrap_admin", return_value=0) as create, patch("sys.stdin") as stdin:
        stdin.buffer = io.BytesIO(pem.encode("ascii"))
        assert cli.main(["bootstrap-admin", "admin", "--aaguid", str(model), "--root-stdin"]) == 0
        create.assert_called_once_with("admin", "", model, pem)


@pytest.mark.parametrize(
    "options", [["--aaguid", str(uuid.uuid4())], ["--root-stdin"], ["--aaguid", str(uuid.uuid4()), "--root-stdin"]]
)
def test_bootstrap_rejects_missing_or_invalid_root(options: list[str]) -> None:
    with patch.object(cli, "cmd_bootstrap_admin") as create, patch("sys.stdin") as stdin:
        stdin.buffer = io.BytesIO(b"invalid")
        with pytest.raises(SystemExit) as exc:
            cli.main(["bootstrap-admin", "admin", *options])
        assert exc.value.code == 2
        create.assert_not_called()
