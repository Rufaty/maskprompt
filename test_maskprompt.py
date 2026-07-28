#!/usr/bin/env python3
"""Unit tests for maskprompt. Zero dependencies, run with:

    python3 -m unittest test_maskprompt -v
"""
import json
import os
import tempfile
import unittest

import maskprompt as mp


def mask_once(text, **kw):
    vault = mp.new_vault()
    masked, found = mp.mask(text, kw.get("config", {}), vault, kw.get("entropy", False))
    return masked, found, vault


class TestDetectors(unittest.TestCase):
    CASES = {
        "openai_key": "sk-proj-a91f2b7cQdEf8Hj3kLmN0pQ",
        "anthropic_key": "sk-ant-api03-abcdefghijklmnopqrstuv",
        "openrouter_key": "sk-or-v1-" + "a1" * 20,
        "groq_key": "gsk_" + "a" * 40,
        "google_api_key": "AIza" + "B" * 35,
        "huggingface_key": "hf_" + "a" * 34,
        "github_token": "ghp_" + "A" * 36,
        "gitlab_token": "glpat-" + "a" * 20,
        "npm_token": "npm_" + "a" * 36,
        "notion_token": "ntn_" + "a" * 40,
        "aws_access_key": "AKIA" + "A" * 16,
        "stripe_key": "sk_live_" + "a" * 16,
        "sendgrid_key": "SG." + "a" * 22 + "." + "b" * 43,
        "slack_token": "xoxb-1234567890-abcdefghij",
        "jwt": "eyJ" + "a" * 10 + "." + "eyJbbbbbbbb" + "." + "c" * 12,
        "telegram_bot": "123456789:AA" + "a" * 33,
    }

    def test_provider_keys_detected(self):
        for name, sample in self.CASES.items():
            with self.subTest(detector=name):
                claims = mp.detect(f"key is {sample} ok", {})
                self.assertTrue(claims, f"{name} sample not detected")
                self.assertEqual(claims[0][2], name)

    def test_email_and_card(self):
        masked, found, _ = mask_once("mail a@b.com card 4242 4242 4242 4242")
        self.assertIn("<EMAIL_1>", masked)
        self.assertIn("<CREDITCARD_1>", masked)

    def test_luhn_rejects_non_card_numbers(self):
        masked, found, _ = mask_once("order id 1234 5678 9012 3456")
        self.assertNotIn("<CREDITCARD_1>", masked)

    def test_private_key_block(self):
        blob = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        masked, _, _ = mask_once(blob)
        self.assertEqual(masked, "<PRIVATE_KEY_1>")

    def test_assignment_secret(self):
        masked, _, _ = mask_once("password=Hunter2Guessme")
        self.assertIn("<SECRET_1>", masked)

    def test_clean_text_untouched(self):
        text = "Explain how a binary tree works, with a diagram."
        masked, found, _ = mask_once(text)
        self.assertEqual(masked, text)
        self.assertEqual(found, [])

    def test_entropy_optional(self):
        blob = "zX9kQ2mP7vL4nR8tW3yB6cF1gH5jD0sA"
        masked_off, _, _ = mask_once(f"blob {blob}")
        masked_on, _, _ = mask_once(f"blob {blob}", entropy=True)
        self.assertIn(blob, masked_off)
        self.assertNotIn(blob, masked_on)


class TestVault(unittest.TestCase):
    def test_round_trip(self):
        vault = mp.new_vault()
        text = "mail a@b.com and key sk-proj-a91f2b7cQdEf8Hj3kLmN0pQ"
        masked, _ = mp.mask(text, {}, vault)
        self.assertNotIn("a@b.com", masked)
        self.assertEqual(mp.unmask(masked, vault), text)

    def test_stable_tags_across_runs(self):
        vault = mp.new_vault()
        m1, _ = mp.mask("contact a@b.com", {}, vault)
        m2, _ = mp.mask("again a@b.com and new c@d.com", {}, vault)
        self.assertIn("<EMAIL_1>", m1)
        self.assertIn("<EMAIL_1>", m2)
        self.assertIn("<EMAIL_2>", m2)

    def test_existing_tags_preserved(self):
        vault = mp.new_vault()
        masked, found = mp.mask("use <APIKEY_1> here", {}, vault)
        self.assertEqual(masked, "use <APIKEY_1> here")
        self.assertEqual(found, [])

    def test_masking_is_idempotent(self):
        vault = mp.new_vault()
        m1, _ = mp.mask("mail a@b.com", {}, vault)
        m2, _ = mp.mask(m1, {}, vault)
        self.assertEqual(m1, m2)

    def test_vault_file_permissions(self):
        vault = mp.new_vault()
        mp.mask("a@b.com", {}, vault)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "v.json")
            mp.save_vault(path, vault)
            if os.name == "posix":
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            loaded = mp.load_vault(path)
            self.assertEqual(loaded["by_token"], vault["by_token"])

    def test_old_flat_vault_migrates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "old.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"<EMAIL_1>": "a@b.com"}, fh)
            vault = mp.load_vault(path)
            self.assertEqual(mp.unmask("mail <EMAIL_1>", vault), "mail a@b.com")


class TestConfig(unittest.TestCase):
    def test_allowlist(self):
        masked, _, _ = mask_once("mail noreply@example.com",
                                 config={"allowlist": ["noreply@example.com"]})
        self.assertIn("noreply@example.com", masked)

    def test_disable_detector(self):
        masked, _, _ = mask_once("call +1 555 123 4567", config={"disable": ["phone"]})
        self.assertNotIn("<PHONE_1>", masked)

    def test_custom_pattern(self):
        cfg = {"custom": [{"name": "employee_id", "prefix": "EMPID", "pattern": r"EMP-\d{5}"}]}
        masked, _, _ = mask_once("badge EMP-12345", config=cfg)
        self.assertIn("<EMPID_1>", masked)


class TestScanner(unittest.TestCase):
    def test_scan_reports_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "cfg.env"), "w", encoding="utf-8") as fh:
                fh.write("# comment\nOPENAI=sk-proj-a91f2b7cQdEf8Hj3kLmN0pQ\n")
            vault = mp.new_vault()
            findings = mp.scan_repo(tmp, {}, vault, False, None)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["file"], "cfg.env")
            self.assertEqual(findings[0]["type"], "openai_key")
            self.assertEqual(findings[0]["line"], 2)

    def test_scan_writes_masked_copy(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out:
            with open(os.path.join(tmp, "a.txt"), "w", encoding="utf-8") as fh:
                fh.write("mail a@b.com\n")
            mp.scan_repo(tmp, {}, mp.new_vault(), False, out)
            with open(os.path.join(out, "a.txt"), encoding="utf-8") as fh:
                self.assertIn("<EMAIL_1>", fh.read())

    def test_scan_skips_ignored_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            hidden = os.path.join(tmp, "node_modules")
            os.makedirs(hidden)
            with open(os.path.join(hidden, "x.js"), "w", encoding="utf-8") as fh:
                fh.write("key sk-proj-a91f2b7cQdEf8Hj3kLmN0pQ\n")
            findings = mp.scan_repo(tmp, {}, mp.new_vault(), False, None)
            self.assertEqual(findings, [])


class TestCli(unittest.TestCase):
    def test_double_dash_flags_work(self):
        args = mp.build_parser().parse_args(["--text", "hi", "--no-vault", "--quiet"])
        self.assertEqual(args.text, "hi")
        self.assertTrue(args.no_vault)

    def test_fail_on_findings_flag_parses(self):
        args = mp.build_parser().parse_args(["-scan", ".", "-fail-on-findings"])
        self.assertTrue(args.fail_on_findings)


if __name__ == "__main__":
    unittest.main()
