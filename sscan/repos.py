"""ローカルのgitリポジトリ: コミット履歴の秘密情報（gitleaks）・.env の追跡・依存の既知脆弱性（osv-scanner）。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .common import WHOLE, ROOT, Result, run, run_json, short_err, tool

GITLEAKS = OSV = None
# どちらかがもう一方の一部にならない題名にする（比較から外す指定は、題名の一部で当てるため）
OSV_TITLE, LOOSE_TITLE = "依存パッケージに既知の脆弱性", "git未登録の lock に既知の脆弱性"

M = "repos"
SKIP_DIRS = {"node_modules", ".venv", "venv", ".next", "dist", "build", ".git", "__pycache__", ".cache", "vendor", "Pods"}
ENV_TRACKED = re.compile(r"(^|/)\.env(\.[\w-]+)?$")
ENV_OK = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)
# osv-scanner が --lockfile で読めるファイル名（2.7 で確認）。読めない名前を渡すと、その回の検査が全部止まる
LOCK = re.compile(r"""(?:^|/)(?:
    package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock
    |[^/]*requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|pylock(?:\.[^/]+)?\.toml
    |Gemfile\.lock|gems\.locked|go\.mod|Cargo\.lock|composer\.lock|mix\.lock|conan\.lock|renv\.lock
    |pom\.xml|(?:buildscript-)?gradle\.lockfile|gradle/verification-metadata\.xml
    |pubspec\.lock|package_config\.json|Package\.resolved|stack\.yaml\.lock|cabal\.project\.freeze
    |packages\.lock\.json|packages\.config|[^/]+\.deps\.json
)$""", re.X)


def _common_dir(repo: Path) -> str:
    """git の共通ディレクトリ。worktree どうしと本体で同じ値になる。読めなければ空文字。"""
    _, out, _ = run(["git", "-C", str(repo), "rev-parse", "--path-format=absolute", "--git-common-dir"], 10)
    return out.strip()


def discover(roots: list[str], exclude: list[str], max_depth: int) -> dict[str, Path]:
    """見つけたリポジトリを {git の共通ディレクトリ: フォルダ} で返す。"""
    found = []
    for root in roots:
        root = Path(os.path.expanduser(root))
        if not root.is_dir():
            continue
        base_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root):
            p = Path(dirpath)
            if ".git" in dirnames or ".git" in filenames:
                found.append(p)
            if len(p.parts) - base_depth >= max_depth:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not any(x in str(p / d) for x in exclude)]
    # worktree は本体と履歴を共有するので、git の共通ディレクトリごとに1つ（パスが最も短いもの）だけ残す
    by_common: dict[str, Path] = {}
    for repo in sorted(set(found), key=lambda x: (len(x.parts), str(x))):
        by_common.setdefault(_common_dir(repo) or str(repo), repo)
    return by_common


def _remote(repo: Path) -> str:
    _, out, _ = run(["git", "-C", str(repo), "remote", "get-url", "origin"], 10)
    m = re.search(r"github\.com[:/]([^/]+/[^/\s]+?)(?:\.git)?$", out.strip())
    return m.group(1).lower() if m else ""


def _owners_and_public() -> tuple[set[str], set[str]]:
    """自分と所属orgのアカウント名、そこが持つ public リポジトリ。"""
    pub = set()
    me, _ = run_json(["gh", "api", "user", "--jq", "{login: .login}"])
    orgs, _ = run_json(["gh", "api", "user/orgs", "--jq", "[.[].login]"])
    owners = ([me["login"]] if me else []) + (orgs or [])
    for o in owners:
        data, _ = run_json(["gh", "repo", "list", o, "--visibility", "public", "--limit", "1000", "--json", "nameWithOwner"], 60)
        pub |= {d["nameWithOwner"].lower() for d in data or []}
    return {o.lower() for o in owners}, pub


DEFAULT_ROOTS = ["~/dev", "~/work", "~/projects", "~/src", "~/code", "~/Developer", "~/repos", "~/git", "~/Documents/GitHub"]


def scan(cfg: dict) -> Result:
    global GITLEAKS, OSV
    c = cfg.get("repos", {})
    r = Result()
    GITLEAKS, OSV = tool("gitleaks"), tool("osv-scanner")
    if not GITLEAKS:
        c = {**c, "gitleaks": False, "secret_dirs": []}
        r.cov(M, "gitleaks", "skip", "未インストール（scripts/install-tools.sh で入る）。秘密情報の検査を省略", blocks=[("秘密情報", "")])
    if not OSV:
        c = {**c, "osv": False}
        r.cov(M, "osv-scanner", "skip", "未インストール（scripts/install-tools.sh で入る）。依存の脆弱性検査を省略", blocks=[(OSV_TITLE, ""), (LOOSE_TITLE, "")])
    roots = c.get("roots") or [d for d in DEFAULT_ROOTS if Path(os.path.expanduser(d)).is_dir()]
    found = discover(roots, c.get("exclude", ["/_archive/", "/node_modules/"]), c.get("max_depth", 6))
    repos = sorted(found.values())
    owners, public = _owners_and_public()
    # 他者のリポジトリを手元にcloneしただけのもの（llama.cpp 等）は自分の漏えい・脆弱性ではないので外す
    theirs = [p for p in repos if owners and (rm := _remote(p)) and rm.split("/")[0] not in owners]
    repos = [p for p in repos if p not in theirs]
    r.cov(M, "対象リポジトリ", "ok", f"{len(repos)}件（他者のリポジトリ {len(theirs)}件は対象外）")
    tally: list[Counter] = []
    with ThreadPoolExecutor(max_workers=c.get("workers", 4)) as ex:
        for sub in ex.map(lambda p: _safe_repo(p, public, c, set(found), tally), repos):
            r.extend(sub)
    if c.get("osv", True):
        n = sum(tally, Counter())
        r.cov(M, "依存の検査の内訳", "ok", _lock_counts(n))
    for d in c.get("secret_dirs", ["~/.claude/skills"]):
        _scan_dir(r, Path(os.path.expanduser(d)))
    return r


def _scan_dir(r: Result, d: Path):
    """gitで管理していない置き場（スキル等）を作業ツリーのまま検査する。"""
    if not d.is_dir():
        return
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        rp = tf.name
    try:
        rc, _, err = run([GITLEAKS, "dir", str(d), "--redact", "--no-banner", "--log-level", "error",
                          "--max-target-megabytes", "2", "--report-format", "json", "--report-path", rp, "--exit-code", "0"], 600)
        if rc != 0:
            r.cov(M, f"gitleaks {_label(d)}", "error", short_err(err[-200:]), blocks=[("ローカルの置き場", _label(d))])
            return
        by_file: dict[str, list[str]] = {}
        own_reports = str(ROOT / "reports")
        for l in json.loads(Path(rp).read_text() or "[]"):
            if l.get("File", "").startswith(own_reports):  # このツール自身のレポート（差分キーのハッシュが誤検知される）
                continue
            by_file.setdefault(l.get("File", "?"), []).append(f'{l.get("RuleID")} 行{l.get("StartLine")}')
        for f, hits in by_file.items():
            r.add(M, "medium", "ファイルに秘密情報らしき文字列（ローカルの置き場）", _label(Path(f)),
                  "値は伏せ字\n" + "\n".join(hits[:10]),
                  "本物のキーなら環境変数（~/.zshenv）へ移し、共有・公開するスキルに含めない。偽値なら無視",
                  key=f"dirleak|{f}")
        r.cov(M, f"秘密情報検査 {_label(d)}", "ok", f"{len(by_file)}ファイル")
    finally:
        Path(rp).unlink(missing_ok=True)


def _safe_repo(repo: Path, public: set[str], c: dict, known: set[str], tally: list[Counter]) -> Result:
    try:
        return _scan_repo(repo, public, c, known, tally)
    except Exception as e:  # noqa: BLE001  1リポの失敗で全体を止めない
        r = Result()
        r.cov(M, _label(repo), "error", type(e).__name__, blocks=[("", _label(repo) + "  ")])
        return r


def _label(repo: Path) -> str:
    return str(repo).replace(str(Path.home()), "~")


def _tracked_locks(repo: Path) -> list[str] | None:
    """git に登録されていて、いま手元にもある lock の絶対パス。一覧を読めなければ None。"""
    rc, out, _ = run(["git", "-C", str(repo), "ls-files", "-z"], 60)  # -z: 日本語のパスを引用符つきに変えさせない
    if rc != 0:
        return None
    return [str(repo / f) for f in out.split("\0") if LOCK.search(f) and (repo / f).is_file()]


def _digest(path: str) -> str:
    """中身が同じ lock（ビルドの出力や、つながりの切れた作業用コピー）を重ねて数えないための値。"""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return path


def _nfc(path: str) -> str:
    """macOS では git の一覧と実ファイルで濁点の持ち方が違うことがあるので、比べる前にそろえる。"""
    return unicodedata.normalize("NFC", path)


def _locks(repo: Path, known: set[str]) -> tuple[list[str], list[str], Counter] | None:
    """git に登録された lock・未登録の lock・件数の内訳（checked / copies / untracked）。一覧を読めなければ None。

    フォルダごと検査すると、中にある作業用コピー（worktree）や別のリポジトリの分まで重ねて数えてしまうので、
    git に登録された lock だけを選ぶ。known は単独で検査する（または対象外と決めた）リポジトリの共通ディレクトリ。
    重複ではないものは、見落とさないようここで一緒に見る:
    - known に無い入れ子のリポジトリ（max_depth より深い所など）の lock
    - 作業用コピーの lock のうち、本体の同じ場所には無いもの（同じ場所のものは1つだけ）"""
    locks = _tracked_locks(repo)
    if locks is None:
        return None
    n = Counter()
    here = {own := _common_dir(repo)}
    picked, places = {_nfc(p) for p in locks}, {(own, _nfc(os.path.relpath(p, repo))) for p in locks}
    seen = {_digest(p) for p in locks}
    # フォルダごとの扱い: (数えない相手か, 相対パスの起点, 起点の共通ディレクトリ)
    kinds, loose = {str(repo): (False, str(repo), own)}, []
    for dirpath, dirnames, filenames in os.walk(repo):
        skip, base, common = kinds.pop(dirpath)
        if not skip and dirpath != str(repo) and (".git" in dirnames or ".git" in filenames) and (found := _common_dir(Path(dirpath))):
            if found in known and found not in here:
                skip = True  # 単独で検査する（または対象外と決めた）リポジトリ
            else:
                base, common = dirpath, found
                here.add(found)
                for p in _tracked_locks(Path(dirpath)) or []:
                    place = (common, _nfc(os.path.relpath(p, base)))
                    if place not in places:
                        places.add(place)
                        picked.add(_nfc(p))
                        seen.add(_digest(p))
                        locks.append(p)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        kinds.update({os.path.join(dirpath, d): (skip, base, common) for d in dirnames})
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            if not LOCK.search(p) or _nfc(p) in picked or not os.path.isfile(p):
                continue
            place = (common, _nfc(os.path.relpath(p, base)))
            if skip or place in places or (d := _digest(p)) in seen:
                n["copies"] += 1
                continue
            places.add(place)
            seen.add(d)
            loose.append(p)
    n["checked"], n["untracked"] = len(locks), len(loose)
    return locks, loose, n


def _lock_counts(n: Counter) -> str:
    return (f"lock {n['checked'] + n['untracked']}件を検査（うち git未登録 {n['untracked']}）"
            f"・重複として対象外 {n['copies']}件（作業用コピー・別に扱うリポジトリ・中身が同じもの）。本体の外にある作業用コピーは見ていない")


UNREADABLE = re.compile(r"extraction failed|could not determine extractor|failed to resolve path")
MAX_LOCKS = 500  # 1回に渡す lock の数。多すぎるとコマンドの長さの上限を超える


def _osv_results(locks: list[str], timeout: int) -> tuple[list[dict], list[str], str]:
    """osv-scanner の結果と、検査できなかった lock、そのエラー文。"""
    if len(locks) <= MAX_LOCKS:
        # 先頭の ":" は「種類はファイル名で決める」の指定。パスに ":" が入っていても取り違えられない
        rc, out, err = run([OSV, "scan", "source", "--format", "json", *[a for p in locks for a in ("--lockfile", f":{p}")]], timeout)
        # 0＝なし・1＝脆弱性あり・128＝対象なし。通信できないときなどは、JSON が空の結果で出ても 127 になる
        try:
            data = json.loads(out[out.find("{"):]) if "{" in out else None
        except json.JSONDecodeError:
            data = None
        results = (data or {}).get("results") or []
        if rc in (0, 128) or (rc == 1 and data is not None) or "No package sources found" in (err + out):
            return results, [], ""
        if len(locks) == 1 or not UNREADABLE.search(err):
            return results, locks, short_err(err[-200:]) or f"exit {rc}"
    # 読めない lock が1つでもあると全体が止まるので、半分ずつに分けて読める分は検査する
    mid = len(locks) // 2
    (r1, bad1, e1), (r2, bad2, e2) = _osv_results(locks[:mid], timeout), _osv_results(locks[mid:], timeout)
    return r1 + r2, bad1 + bad2, e1 or e2


def _deps(r: Result, repo: Path, where: str, is_public: bool, inactive: bool, timeout: int, known: set[str], tally: list[Counter]):
    label = _label(repo)
    # 確認できなかったときに、前回との比較から外す指摘（登録済み・未登録で分ける）
    blocks = [(OSV_TITLE, label + "  ")]
    loose_blocks = [(LOOSE_TITLE, label + "  ")]
    got = _locks(repo, known)
    if got is None:
        r.cov(M, f"osv {label}", "error", "git ls-files を読めない", blocks=blocks + loose_blocks)
        return
    locks, loose, n = got
    tally.append(n)
    if n["copies"] or n["untracked"]:
        r.cov(M, f"依存の検査 {label}", "ok", _lock_counts(n))
    # git未登録の lock は手元の試作が多いので、登録済みの分と混ぜず1段下げて出す。
    # 登録済みが1つも無いリポジトリでは、それが本体なので下げない
    for paths, extra in ((locks or loose, False), (loose if locks else [], True)):
        if not paths:
            continue
        results, bad, err = _osv_results(paths, timeout)
        if bad:
            names = ", ".join(os.path.relpath(p, repo) for p in bad[:3])
            r.cov(M, f"osv {label}", "error", f"検査できない lock {len(bad)}件（{names}）: {err}", blocks=loose_blocks if extra else blocks)
        _osv(r, {"results": results}, where, is_public, inactive, extra)


def _scan_repo(repo: Path, public: set[str], c: dict, known: set[str], tally: list[Counter]) -> Result:
    r = Result()
    remote = _remote(repo)
    is_public = remote in public
    inactive = any(x in str(repo) for x in ("/_archive/", "/_inactive/"))
    where = _label(repo) + (f"  ({remote}・公開)" if is_public else (f"  ({remote})" if remote else "  (リモートなし)"))

    # 1) .env の追跡
    _, out, _ = run(["git", "-C", str(repo), "ls-files"], 30)
    tracked = [f for f in out.splitlines() if ENV_TRACKED.search(f) and not ENV_OK.search(f)]
    if tracked:
        r.add(M, "critical" if is_public else "high", ".env ファイルがgitに登録されている", where,
              "\n".join(tracked[:20]),
              "git rm --cached で追跡を外し .gitignore に追加。中のキーは漏れた前提でローテーションする")

    # 2) コミット履歴の秘密情報（値は redact）
    if c.get("gitleaks", True):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            rp = tf.name
        try:
            rc, _, err = run([GITLEAKS, "git", str(repo), "--redact", "--no-banner", "--log-level", "error",
                              "--report-format", "json", "--report-path", rp, "--exit-code", "0"], timeout=c.get("gitleaks_timeout", 600))
            if rc == 0:
                leaks = json.loads(Path(rp).read_text() or "[]")
                by_rule: dict[str, list[str]] = {}
                for l in leaks:
                    by_rule.setdefault(l.get("RuleID", "?"), []).append(f'{l.get("File")}:{l.get("StartLine")} ({(l.get("Commit") or "")[:7]})')
                for rule, locs in by_rule.items():
                    sev = "critical" if is_public else ("medium" if inactive else "high")
                    r.add(M, sev, f"コミット履歴に秘密情報らしき文字列: {rule}", where,
                          f"{len(locs)}箇所（値は伏せ字）\n" + "\n".join(sorted(set(locs))[:15]),
                          "①そのキーを発行元で無効化・再発行 ②テスト用の偽値なら .gitleaksignore に登録 ③公開リポなら履歴からの除去も検討（git filter-repo）",
                          key=f"leak|{repo}|{rule}")
            else:
                r.cov(M, f"gitleaks {_label(repo)}", "error", short_err(err[-200:]), blocks=[("コミット履歴", _label(repo) + "  ")])
        finally:
            Path(rp).unlink(missing_ok=True)

    # 3) 依存の既知脆弱性
    if c.get("osv", True):
        _deps(r, repo, where, is_public, inactive, c.get("osv_timeout", 300), known, tally)
    return r


def _sev_of(group: dict) -> str:
    try:
        score = float(group.get("max_severity") or 0)
    except ValueError:
        score = 0
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _osv(r: Result, data: dict, where: str, is_public: bool, inactive: bool, loose: bool = False):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    top: list[tuple[str, str]] = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            name = f'{pkg["package"]["name"]}@{pkg["package"].get("version", "")}'
            for g in pkg.get("groups", []):
                s = _sev_of(g)
                counts[s] += 1
                if s in ("critical", "high"):
                    top.append((s, f'{name}: {", ".join(g.get("aliases", g.get("ids", []))[:2])}'))
    total = sum(counts.values())
    if not total:
        return
    worst = next(s for s in ("critical", "high", "medium", "low") if counts[s])
    # 依存の脆弱性は外から突ける状態か（本番で動いているか）が分からないので1段下げ、
    # 「緊急」は公開中の漏えいなど今すぐ悪用できるものに残す。休眠リポはさらに1段下げる
    worst = {"critical": "high", "high": "medium", "medium": "low"}.get(worst, "low")
    if inactive or loose:
        worst = {"high": "medium", "medium": "low"}.get(worst, "low")
    summary = " / ".join(f"{k}:{v}" for k, v in counts.items() if v)
    r.add(M, worst, LOOSE_TITLE if loose else OSV_TITLE, where,
          f"{total}件（{summary}）\n" + "\n".join(t for _, t in sorted(top)[:12]),
          "npm audit fix / pip install -U <pkg> 等で更新し、動作確認してからPR。休眠中なら archive 化も検討",
          key=f"osv-loose|{where}" if loose else f"osv|{where}")
