"""Tests for the completion command."""

from click.testing import CliRunner

from kseal.cli import main


class TestCompletion:
    def test_zsh_prints_completion_script(self):
        result = CliRunner().invoke(main, ["completion", "zsh"])

        assert result.exit_code == 0
        assert "_KSEAL_COMPLETE" in result.output

    def test_unsupported_shell_fails(self, monkeypatch):
        monkeypatch.setattr("kseal.cli.get_completion_class", lambda shell: None)

        result = CliRunner().invoke(main, ["completion", "zsh"])

        assert result.exit_code == 1
        assert "Unsupported shell" in result.output
