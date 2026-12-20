from cipherlab import __version__
from cipherlab.cli.main import main


def test_version_is_set():
    assert __version__


def test_cli_runs_without_arguments():
    assert main([]) == 0
