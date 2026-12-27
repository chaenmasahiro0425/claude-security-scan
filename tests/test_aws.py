"""AWS の判定のテスト。外へは通信しない。

実行: python3 -m unittest discover -s tests
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sscan import aws  # noqa: E402
from sscan.common import Result  # noqa: E402

NONE_LEFT = {"AccountPasswordPresent": 0, "AccountAccessKeysPresent": 0, "AccountSigningCertificatesPresent": 0}


class RootMfa(unittest.TestCase):
    def root(self, **summary) -> list[tuple[str, str]]:
        def fake(profile, *args, **kw):
            return ({"SummaryMap": summary}, "") if "get-account-summary" in args else (None, "")

        r = Result()
        with mock.patch.object(aws, "_aws", fake):
            aws._account(r, "demo", "000000000000", ["us-east-1"])
        return [(f.severity, f.title) for f in r.findings if "ルートユーザー" in f.title]

    def test_no_root_credentials_is_not_critical(self):
        self.assertEqual(self.root(AccountMFAEnabled=0, **NONE_LEFT), [("info", "ルートユーザーの認証情報がない")])

    def test_any_remaining_credential_stays_critical(self):
        for k in NONE_LEFT:
            with self.subTest(k):
                self.assertIn(("critical", "ルートユーザーにMFAがない"), self.root(AccountMFAEnabled=0, **{**NONE_LEFT, k: 1}))

    def test_missing_field_stays_critical(self):
        self.assertEqual(self.root(AccountMFAEnabled=0), [("critical", "ルートユーザーにMFAがない")])
        for k in NONE_LEFT:
            with self.subTest(k):
                rest = {x: v for x, v in NONE_LEFT.items() if x != k}
                self.assertEqual(self.root(AccountMFAEnabled=0, **rest), [("critical", "ルートユーザーにMFAがない")])

    def test_mfa_enabled_is_quiet(self):
        self.assertEqual(self.root(AccountMFAEnabled=1, **{**NONE_LEFT, "AccountPasswordPresent": 1}), [])


if __name__ == "__main__":
    unittest.main()
