"""依存の検査で lock を選ぶ部分のテスト。一時フォルダに git リポジトリを作って確かめる。外へは通信しない。

実行: python3 -m unittest discover -s tests
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sscan import report, repos  # noqa: E402
from sscan.common import Result  # noqa: E402

# 利用者の git の設定（署名・フック・名前）に左右されないよう、必要な分だけ渡す
GIT_ENV = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


def git(repo: Path, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV)


def put(path: Path, text: str = "{}"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def make_repo(path: Path, *locks: str):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    for name in locks:
        put(path / name)
        git(path, "add", "-f", name)
    git(path, "commit", "-q", "--allow-empty", "-m", "init")


class PickLocks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name).resolve()
        self.repo = self.top / "app"

    def pick(self, *known: Path):
        locks, self.loose, n = repos._locks(self.repo, {repos._common_dir(p) for p in (self.repo, *known)})
        return sorted(os.path.relpath(p, self.repo) for p in locks), (n["checked"], n["copies"], n["untracked"])

    def test_worktree_copies_are_not_counted_twice(self):
        make_repo(self.repo, "package-lock.json", "資料/デモ/yarn.lock")
        for name in ("one", "two"):
            git(self.repo, "worktree", "add", "-q", "-b", name, str(self.repo / ".claude/worktrees" / name))
        self.assertEqual(self.pick(), (["package-lock.json", "資料/デモ/yarn.lock"], (2, 4, 0)))

    def test_lock_only_in_worktrees_is_checked_once(self):
        make_repo(self.repo, "package-lock.json")
        for name in ("one", "two"):
            copy = self.repo / ".claude/worktrees" / name
            git(self.repo, "worktree", "add", "-q", "-b", name, str(copy))
            put(copy / "console/yarn.lock")
            git(copy, "add", "console/yarn.lock")
        self.assertEqual(self.pick(), ([".claude/worktrees/one/console/yarn.lock", "package-lock.json"], (2, 3, 0)))

    def test_untracked_lock_is_kept_apart(self):
        make_repo(self.repo, "package-lock.json")
        put(self.repo / "sub/package-lock.json")
        put(self.repo / "node_modules/x/package-lock.json")  # 入れた部品の中身は数えない
        self.assertEqual(self.pick(), (["package-lock.json"], (1, 0, 1)))
        self.assertEqual(self.loose, [str(self.repo / "sub/package-lock.json")])

    def test_deleted_lock_is_not_passed(self):
        make_repo(self.repo, "package-lock.json", "old/yarn.lock")
        (self.repo / "old/yarn.lock").unlink()
        self.assertEqual(self.pick(), (["package-lock.json"], (1, 0, 0)))

    def test_nested_repository(self):
        api = self.repo / "products/api"
        make_repo(self.repo, "package-lock.json")
        make_repo(api, "poetry.lock")
        put(api / "tmp/yarn.lock")
        # 単独で検査するリポジトリの分は、ここでは数えない
        self.assertEqual(self.pick(api), (["package-lock.json"], (1, 2, 0)))
        # ほかで検査されない入れ子は、見落とさないようここで一緒に見る
        self.assertEqual(self.pick(), (["package-lock.json", "products/api/poetry.lock"], (2, 0, 1)))

    def test_not_a_repository(self):
        self.repo.mkdir()
        self.assertIsNone(repos._locks(self.repo, set()))

    def test_lock_names(self):
        for ok in ("package-lock.json", "a/requirements-dev.txt", "gradle/verification-metadata.xml", "x/app.deps.json", "go.mod"):
            self.assertTrue(repos.LOCK.search(ok), ok)
        for ng in ("package.json", "a/my-package-lock.json", "requirements/base.txt", "deps.json", "deno.lock", "go.mod.bak"):
            self.assertFalse(repos.LOCK.search(ng), ng)


def osv_result(path: str) -> dict:
    return {"source": {"path": path}, "packages": [{"package": {"name": "demo", "version": "1.0.0"}, "groups": [{"ids": ["GHSA-demo"], "max_severity": "7.5"}]}]}


class RunOsv(unittest.TestCase):
    REPO = Path("/tmp/example/app")

    def deps(self, locks: list[str], n: dict, broken: str = "", loose: list[str] = []) -> tuple[Result, list[list[str]]]:
        calls = []

        def fake(cmd, timeout=0, cwd=None):
            calls.append(cmd)
            given = [a.removeprefix(":") for a in cmd if a.startswith(":")]
            if broken in given:
                return 127, "", "Error during extraction: broken\nextraction failed on specified lockfile"
            return 1, json.dumps({"results": [osv_result(p) for p in given]}), ""

        r, tally = Result(), []
        with mock.patch.object(repos, "run", fake), mock.patch.object(repos, "OSV", "osv-scanner"), \
                mock.patch.object(repos, "_locks", lambda repo, known: (locks, loose, Counter(n))):
            repos._deps(r, self.REPO, f"{self.REPO}  (example-inc/app)", False, False, 10, set(), tally)
        self.assertEqual(tally, [Counter(n)])
        return r, calls

    def test_only_given_locks_are_passed(self):
        r, calls = self.deps(["/a/yarn.lock", "/b/go.mod"], {"checked": 2, "copies": 3})
        self.assertEqual(len(calls), 1)
        self.assertNotIn("-r", calls[0])
        self.assertEqual(calls[0][-4:], ["--lockfile", ":/a/yarn.lock", "--lockfile", ":/b/go.mod"])
        self.assertTrue(r.findings[0].detail.startswith("2件（high:2）"))
        self.assertEqual([(c.status, c.message) for c in r.coverage],
                         [("ok", "lock 2件を検査（うち git未登録 0）・重複として対象外 3件（作業用コピーや別に扱うリポジトリの分）")])

    def test_one_broken_lock_does_not_hide_the_others(self):
        bad = f"{self.REPO}/bad/yarn.lock"
        r, calls = self.deps([f"{self.REPO}/yarn.lock", bad, f"{self.REPO}/go.mod"], {"checked": 3}, broken=bad)
        self.assertGreater(len(calls), 1)
        self.assertTrue(r.findings[0].detail.startswith("2件（high:2）"))
        self.assertEqual([c.status for c in r.coverage], ["error"])
        self.assertTrue(r.coverage[0].message.startswith("検査できない lock 1件（bad/yarn.lock）"))

    def test_many_locks_are_split(self):
        r, calls = self.deps([f"/a/{i}/yarn.lock" for i in range(1201)], {"checked": 1201})
        self.assertTrue(all(c.count("--lockfile") <= repos.MAX_LOCKS for c in calls))
        self.assertTrue(r.findings[0].detail.startswith("1201件"))
        self.assertEqual(r.coverage, [])

    def test_untracked_locks_are_reported_one_step_lower(self):
        r, calls = self.deps(["/a/yarn.lock"], {"checked": 1, "untracked": 2}, loose=["/a/x/yarn.lock", "/a/y/yarn.lock"])
        self.assertEqual(len(calls), 2)
        self.assertEqual([(f.severity, f.title, f.detail[:2]) for f in r.findings],
                         [("medium", "依存パッケージに既知の脆弱性", "1件"), ("low", "依存パッケージに既知の脆弱性（git未登録の lock）", "2件")])
        self.assertEqual(len({f.key for f in r.findings}), 2)

    def test_repository_with_only_untracked_locks_keeps_its_finding(self):
        tracked, _ = self.deps(["/a/yarn.lock"], {"checked": 1})
        loose, _ = self.deps([], {"untracked": 1}, loose=["/a/yarn.lock"])
        as_dicts = [[f.to_dict() for f in r.findings] for r in (loose, tracked)]
        self.assertEqual(report.diff(*as_dicts, [c.to_dict() for c in loose.coverage])[1], [])
        self.assertEqual([(f.severity, f.key) for f in loose.findings], [(f.severity, f.key) for f in tracked.findings])

    def test_unreadable_list_is_not_resolved(self):
        r = Result()
        with mock.patch.object(repos, "_locks", lambda repo, known: None):
            repos._deps(r, self.REPO, f"{self.REPO}  (example-inc/app)", False, False, 10, set(), [])
        before = {"module": "repos", "severity": "high", "title": "依存パッケージに既知の脆弱性", "target": f"{self.REPO}  (example-inc/app)", "key": "k"}
        self.assertEqual(report.diff([], [before], [c.to_dict() for c in r.coverage])[1], [])


if __name__ == "__main__":
    unittest.main()
