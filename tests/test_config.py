import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

from proof.cli import main
from proof.config import load_config


class ConfigPrecedenceTests(unittest.TestCase):
    def setUp(self):
        self.original_model = os.environ.pop("PROOF_MODEL", None)
        self.original_cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.chdir, self.original_cwd)
        os.chdir(self.tmp.name)

    def tearDown(self):
        if self.original_model is not None:
            os.environ["PROOF_MODEL"] = self.original_model

    def test_model_env_wins_over_file(self):
        Path(".proof.yml").write_text("ai:\n  model: file-model\n", encoding="utf8")
        self.assertEqual(load_config().model, "file-model")
        with mock.patch.dict(os.environ, {"PROOF_MODEL": "env-model"}):
            self.assertEqual(load_config().model, "env-model")

    def test_fail_on_cli_wins_over_file(self):
        subprocess.run(["git", "init", "-q"], check=True)
        Path(".proof.yml").write_text("fail_on: low\n", encoding="utf8")
        with mock.patch("proof.cli.should_fail_ci", return_value=False) as gate:
            result = CliRunner().invoke(main, ["scan", "--fail-on", "critical"])
        self.assertEqual(result.exit_code, 0, result.output)
        # The CLI flag wins over the file's fail_on.
        self.assertEqual(gate.call_args.args[1], "critical")
        with mock.patch("proof.cli.should_fail_ci", return_value=False) as gate:
            result = CliRunner().invoke(main, ["scan"])
        self.assertEqual(result.exit_code, 0, result.output)
        # Without the flag the file's value is used.
        self.assertEqual(gate.call_args.args[1], "low")

    def test_invalid_fail_on_in_file_errors_instead_of_falling_back(self):
        subprocess.run(["git", "init", "-q"], check=True)
        Path(".proof.yml").write_text("fail_on: nope\n", encoding="utf8")
        result = CliRunner().invoke(main, ["scan", "--fail-on", "critical"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Invalid .proof.yml", result.output)
