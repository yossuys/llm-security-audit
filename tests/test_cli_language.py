"""Check CLI language selection and diagnostics without accessing real models."""

import io
import unittest

from llm_security_audit.cli import main


class CLILanguageTests(unittest.TestCase):
    def invoke(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        try:
            code = main(argv, stdout=stdout, stderr=stderr)
        except SystemExit as exc:
            code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help_uses_the_selected_language_at_each_command_level(self):
        for command, en, ja in (
            ((), "Run static security checks on local models.", "ローカルモデルの静的監査"),
            (("scan",), "Run a static model scan.", "モデルを静的に監査"),
            (("baseline", "approve"), "Approve the baseline using its verified checksum.", "確認したチェックサムでベースラインを承認"),
        ):
            with self.subTest(command=command):
                code, out, err = self.invoke("--lang", "en", *command, "--help")
                self.assertEqual((code, err), (0, ""))
                self.assertIn(en, out)
                self.assertIn("usage: llm-audit", out)
                self.assertIn("options:", out)
                code, out, err = self.invoke("--lang=ja", *command, "--help")
                self.assertEqual((code, err), (0, ""))
                self.assertIn(ja, out)
                self.assertIn("使い方: llm-audit", out)
                self.assertIn("オプション:", out)
        self.assertIn("ローカルモデルの静的監査", self.invoke("--help")[1])
        self.assertIn("Run a static model scan.",
                      self.invoke("--config", "scan", "--la", "en", "scan", "--help")[1])

    def test_argument_errors_keep_exit_status_and_context(self):
        for args, en, ja in (
            (("scan",), "is required", "いずれかを指定してください"),
            (("dashboard", "--port", "wrong"), "invalid int value", "整数を指定してください"),
            (("report", "--format", "wrong"), "invalid choice", "選択できません"),
            (("scan", "--path"), "expected one argument", "値を1つ指定してください"),
        ):
            with self.subTest(args=args):
                for lang, expected in (("en", en), ("ja", ja)):
                    code, out, err = self.invoke("--lang", lang, *args)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn(expected, err)
        self.assertEqual(self.invoke("--lang", "wrong", "scan")[0], 2)

    def test_operation_error_is_localized_before_scanning(self):
        code, out, err = self.invoke("--lang", "en", "scan", "--all", "--file-only")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "--file-only requires --path.\n")
        code, out, err = self.invoke("--lang", "ja", "scan", "--all", "--file-only")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "--file-only には --path が必要です\n")
