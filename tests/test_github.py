"""GitHub の判定のテスト。外へは通信しない。

実行: python3 -m unittest discover -s tests
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sscan import github, report  # noqa: E402
from sscan.common import Result  # noqa: E402


class OrgTwoFactor(unittest.TestCase):
    def org(self, answers: dict) -> Result:
        def fake(path, paginate=False):
            return answers.get(path.replace("orgs/example-inc", "").replace("&per_page=100", "").replace("?per_page=100", ""), ([], ""))

        r = Result()
        with mock.patch.object(github, "_api", fake):
            github._org(r, "example-inc")
        return r

    def test_outside_collaborators_without_2fa_are_counted(self):
        r = self.org({"": ({"two_factor_requirement_enabled": True}, ""),
                      "/members?filter=2fa_disabled": ([{"login": "taro-sample"}], ""),
                      "/outside_collaborators?filter=2fa_disabled": ([{"login": "partner-a"}, {"login": "partner-b"}], ""),
                      "/outside_collaborators": ([{"login": "partner-a"}, {"login": "partner-b"}, {"login": "partner-c"}], "")})
        self.assertEqual([(f.title, f.target) for f in r.findings if f.severity == "high"],
                         [("2段階認証を設定していないメンバー", "example-inc / taro-sample"),
                          ("2段階認証を設定していない外部コラボレーター", "example-inc / partner-a"),
                          ("2段階認証を設定していない外部コラボレーター", "example-inc / partner-b")])
        self.assertEqual(len([f for f in r.findings if f.severity == "info"]), 3)  # 全員の一覧は今までどおり「情報」

    def test_unreadable_list_is_reported_as_unchecked(self):
        r = self.org({"": ({"two_factor_requirement_enabled": True}, ""),
                      "/outside_collaborators?filter=2fa_disabled": (None, "HTTP 403")})
        cov = [c.to_dict() for c in r.coverage if c.status != "ok"]
        self.assertEqual([c["item"] for c in cov], ["example-inc 外部コラボレーターの2FA"])
        before = {"module": "github", "severity": "high", "title": "2段階認証を設定していない外部コラボレーター", "target": "example-inc / partner-a", "key": "k"}
        self.assertEqual(report.diff([], [before], cov)[1], [])  # 読めなかっただけなので「解消」にしない

    def test_requirement_text_says_who_is_removed(self):
        r = self.org({"": ({"two_factor_requirement_enabled": False}, "")})
        fix = next(f.fix for f in r.findings if f.title == "組織で2段階認証が必須になっていない")
        self.assertIn("外部コラボレーターは組織から外れる", fix)
        self.assertNotIn("未設定メンバーは外れる", fix)


if __name__ == "__main__":
    unittest.main()
