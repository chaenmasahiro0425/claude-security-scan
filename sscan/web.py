"""公開Webサイト（外からの非破壊チェック）と Vercel プロジェクト設定。

外部サイトへは GET/HEAD を数回送るだけ。攻撃的なスキャン（総当たり・ファジング）はしない。
<プロジェクト名>.vercel.app の本番URLへは原則 GET 1回（同じホスト内の転送だけ2回までたどる）。
並列数と総リクエスト数に上限があり、自動アクセス対策に当たったら回避せず「確認できなかった」に入れる（3回当たったら残りは送らない）。
"""
from __future__ import annotations

import html
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from .common import WHOLE, Result, run_json, short_err, tool

M = "web"
UA = "Mozilla/5.0 (security-scan; owner self-check)"
SECRETISH = re.compile(r"(SECRET|PRIVATE|PASSWORD|TOKEN|SERVICE_ROLE|API_KEY|ACCESS_KEY)", re.I)
ALWAYS_SECRET = re.compile(r"(SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|PERSONAL)", re.I)
PUBLIC_OK = re.compile(r"(ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY|MEASUREMENT|GA_|GTM|POSTHOG|SENTRY_DSN|MAPS_API_KEY|FIREBASE_API_KEY)", re.I)
# Vercel の保護設定（ssoProtection / passwordProtection の deploymentType）の表示名
PROTECTION_JA = {"all": "全URLを保護", "all_except_custom_domains": "カスタムドメイン以外を保護",
                 "prod_deployment_urls_and_all_previews": "標準（デプロイごとのURLとプレビューを保護）", "preview": "プレビューだけ保護"}
# タイトルにこの語があるのに認証なしで開くページは重要度を上げる（設定の sensitive_title_words で変えられる）
SENSITIVE_WORDS = ["社内", "社外秘", "機密", "限定", "関係者", "オファー", "internal", "confidential"]
APP_TITLE = "認証なしで開く .vercel.app の本番URL"
PASS_TITLE = "画面内だけで照合している合言葉の兆候"
APP_BODY_LIMIT = 1_000_000  # 合言葉の兆候を見るために読む上限。本文は保存しない


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def _get(url: str, follow: bool = True, limit: int = 4096, timeout: int = 15):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read(limit), resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(limit) if e.fp else b"", url
    except Exception as e:  # noqa: BLE001
        return None, None, str(e).encode(), url


def _vercel(path: str, team: str):
    sep = "&" if "?" in path else "?"
    return run_json(["vercel", "api", f"{path}{sep}teamId={team}"], 90)


def scan(cfg: dict) -> Result:
    r = Result()
    c = cfg.get("web", {})
    hosts: set[str] = set(c.get("urls", []))
    if c.get("vercel", True) and tool("vercel"):
        hosts |= _vercel_scan(r, c)
    elif c.get("vercel", True):
        r.cov(M, "Vercel", "skip", "vercel CLI が無い。公開サイトは config の urls だけを見る", blocks=WHOLE)
    hosts = {h.replace("https://", "").replace("http://", "").strip("/") for h in hosts}
    hosts = {h for h in hosts if h and not any(x in h for x in c.get("exclude", []))}
    hosts = sorted(hosts)[: c.get("max_sites", 120)]
    r.cov(M, "対象サイト", "ok", f"{len(hosts)}件")
    with ThreadPoolExecutor(max_workers=6) as ex:
        for sub in ex.map(_safe_site, hosts):
            r.extend(sub)
    return r


# ---------------- Vercel ----------------

def vercel_projects(tid: str) -> tuple[list, str]:
    """チームの全プロジェクト。途中のページで失敗したら、そこまでの分とエラー文を返す。"""
    out, nxt = [], None
    while True:
        data, err = _vercel("/v9/projects?limit=100" + (f"&until={nxt}" if nxt else ""), tid)
        if not data:
            return out, short_err(err) or "応答が空"
        out += data.get("projects", [])
        nxt = (data.get("pagination") or {}).get("next")
        if not nxt:
            return out, ""


def _vercel_scan(r: Result, c: dict) -> set[str]:
    hosts: set[str] = set()
    teams, err = run_json(["vercel", "api", "/v2/teams"], 60)
    if not teams:
        r.cov(M, "Vercel", "error", short_err(err) + "（vercel login が必要）", blocks=WHOLE)
        return hosts
    budget = _Budget(int(c.get("vercel_app_max_requests", 400)))
    for t in teams.get("teams", []):
        tid, slug = t["id"], t["slug"]
        projects, err = vercel_projects(tid)
        if err:
            r.cov(M, f"Vercel {slug}", "error", err, blocks=WHOLE)
        else:
            r.cov(M, f"Vercel {slug}", "ok", f"{len(projects)}プロジェクト")
        unprotected, apps = [], []
        for p in projects:
            name = p["name"]
            prod = ((p.get("targets") or {}).get("production") or {})
            for a in prod.get("alias") or []:
                if not a.endswith(".vercel.app") or c.get("include_vercel_app", False):
                    hosts.add(a)
            app = [a for a in prod.get("alias") or [] if a.endswith(".vercel.app") and not any(x in a for x in c.get("exclude", []))]
            if app:  # 本番の別名のうち <プロジェクト名>.vercel.app（無ければ一番短いもの）を1つだけ見る
                apps.append((f"{name}.vercel.app" if f"{name}.vercel.app" in app else min(app, key=len), _protection(p)))
            if not p.get("ssoProtection") and not p.get("passwordProtection"):
                unprotected.append(name)
            for e in p.get("env") or []:
                _env_check(r, slug, name, e)
        if unprotected:
            r.add(M, "low", "プレビューURLに保護（Vercel認証）がかかっていないプロジェクト", f"Vercel {slug}",
                  f"{len(unprotected)}件: " + ", ".join(sorted(unprotected)[:40]),
                  "Project Settings → Deployment Protection → Vercel Authentication を「Standard Protection」に。開発中の画面やAPIが推測URLで見られるのを防ぐ",
                  key=f"vercel-unprotected|{slug}")
        if c.get("vercel_app_check", True):
            _vercel_app_check(r, c, slug, sorted(apps), budget)
        else:  # 止めた検査も「確認していない」と残す（止めただけで、前回の指摘が「解消」にならないように）
            r.cov(M, f"Vercel {slug} 本番URL（.vercel.app）", "skip", "設定で止めている（vercel_app_check = false）", blocks=[(APP_TITLE, ""), (PASS_TITLE, "")])
        if c.get("vercel_env_detail", True):
            with ThreadPoolExecutor(max_workers=6) as ex:
                for sub in ex.map(lambda p: _env_detail(slug, tid, p), [p for p in projects if not p.get("env")]):
                    r.extend(sub)
    return hosts


def _env_check(r: Result, team: str, project: str, e: dict):
    key, typ = e.get("key", ""), e.get("type", "")
    tgt = f"Vercel {team} / {project} / {key}"
    if key.startswith(("NEXT_PUBLIC_", "VITE_", "PUBLIC_", "EXPO_PUBLIC_")) and SECRETISH.search(key) and (ALWAYS_SECRET.search(key) or not PUBLIC_OK.search(key)):
        r.add(M, "high", "ブラウザに配信される環境変数に秘密っぽい名前", tgt,
              "NEXT_PUBLIC_ / VITE_ 付きの変数はJSに埋め込まれ、誰でも読める",
              "サーバー側だけで使う変数名に変え、キーはローテーション。公開前提の値なら無視してよい")
    elif typ == "plain" and SECRETISH.search(key) and not PUBLIC_OK.search(key):
        r.add(M, "medium", "秘密っぽい環境変数が平文(plain)で保存されている", tgt, "",
              "Sensitive 型で登録し直す（チームメンバーやログから値が見えなくなる）")


def _env_detail(team: str, tid: str, p: dict) -> Result:
    r = Result()
    data, err = _vercel(f"/v10/projects/{p['id']}/env", tid)
    if data is None:
        r.cov(M, f"Vercel {team}/{p['name']} env", "error", err, blocks=[("環境変数", f"Vercel {team} / {p['name']} /")])
    for e in (data or {}).get("envs", []):
        _env_check(r, team, p["name"], e)
    return r


# ---------------- <プロジェクト名>.vercel.app の本番URL ----------------

def _protection(p: dict) -> str:
    kinds = [PROTECTION_JA.get((p.get(k) or {}).get("deploymentType"), "あり") + note
             for k, note in (("ssoProtection", ""), ("passwordProtection", "（パスワード）")) if p.get(k)]
    return "・".join(kinds) or "なし"


class _Budget:
    """外へ送るリクエストの総数の上限。自動アクセス対策に3回当たったら、残りは送らない。"""

    def __init__(self, total: int, max_challenges: int = 3):
        self.left, self.challenges, self.max_challenges = max(0, total), 0, max_challenges
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            if self.left <= 0 or self.challenges >= self.max_challenges:
                return False
            self.left -= 1
            return True

    def challenged(self):
        with self._lock:
            self.challenges += 1

    def why(self) -> str:
        return "自動アクセス対策に繰り返し当たったため打ち切り" if self.challenges >= self.max_challenges else "リクエスト数の上限"


def _app_probe(host: str, budget: _Budget) -> dict:
    """本番URLへ GET。状態コードとタイトル、合言葉の兆候（真偽）だけを返す。本文は持ち帰らない。"""
    url = f"https://{host}/"
    for _ in range(3):
        if not budget.take():
            return {"state": "limit"}
        status, headers, body, _ = _get(url, follow=False, limit=APP_BODY_LIMIT)
        if status is None:
            return {"state": "error", "note": "接続できない"}
        h = {k.lower(): v for k, v in headers.items()} if headers is not None else {}
        if h.get("x-vercel-mitigated") or status == 429:
            budget.challenged()  # Vercel の自動アクセス対策（チャレンジ・拒否・回数制限）。回避しない
            return {"state": "challenge", "note": f"HTTP {status}"}
        if not 300 <= status < 400:
            break
        dest = urlsplit(urljoin(url, h.get("location", "")))
        if dest.scheme != "https" or dest.hostname != host:
            on_vercel = (dest.hostname or "") == "vercel.com" or (dest.hostname or "").endswith(".vercel.com")
            return {"state": "protected" if on_vercel else "redirect"}
        url = dest.geturl()  # 同じホスト内の転送（/ → /ja など）だけたどる
    else:
        return {"state": "error"}  # 同じホスト内の転送が続いて、開くかどうかまで行き着けない
    if status == 200:
        try:
            doc = body.decode(headers.get_content_charset() or "utf-8", errors="ignore")
        except LookupError:
            doc = body.decode("utf-8", errors="ignore")
        # 上限まで読んだページは続きがあるかもしれない（partial）。そのときは「スクリプトが無い」と言い切らない
        return {"state": "open", "title": page_title(doc), "signs": client_password_signs(doc), "partial": len(body) >= APP_BODY_LIMIT}
    if status in (401, 403):
        return {"state": "protected"}
    if status in (404, 410):
        return {"state": "gone"}
    return {"state": "error", "note": f"HTTP {status}"}


def _vercel_app_check(r: Result, c: dict, slug: str, apps: list[tuple[str, str]], budget: _Budget):
    """保護設定が「カスタムドメイン以外を保護」でも、<プロジェクト名>.vercel.app の本番URLは認証なしで開くことがある。
    実際に GET して確かめる。apps は (ホスト, 保護設定の表示名)。"""
    if not apps:
        return
    words = [str(w).lower() for w in c.get("sensitive_title_words", SENSITIVE_WORDS) if str(w).strip()]
    workers = max(1, min(int(c.get("vercel_app_workers", 4)), 8))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda a: _app_probe(a[0], budget), apps))
    count = {k: sum(x["state"] == k for x in results) for k in ("open", "protected", "redirect", "gone")}
    unknown: dict[str, list[str]] = {}
    unread: list[str] = []
    for (host, prot), x in zip(apps, results):
        if x["state"] in ("challenge", "limit", "error"):
            unknown.setdefault(x["state"], []).append(host)
        if x["state"] != "open":
            continue
        title, s = x["title"], x["signs"]
        hit = [w for w in words if w in title.lower()]
        detail = f"タイトル:「{title or '（なし）'}」\n保護設定: {prot}"
        partial = x.get("partial", False)
        client = bool(s) and s["compare"] and not s["crypto"]
        hashed = bool(s) and s["crypto"] and not s["compare"]  # 暗号化かハッシュで照合しているらしい（強さまでは見ていない）
        gate = bool(s) and not s["inline"] and not s["external"] and not partial  # スクリプトが無い＝照合はサーバー側。開いているのは入口の画面だけ
        if s:
            how = ("画面内のスクリプトで固定の文字列と照合している" if client else "暗号化・ハッシュの痕跡あり" if hashed
                   else "スクリプトが無いので照合はサーバー側。開いているのは入口の画面だけ" if gate else "照合の方法は読み取れていない")
            detail += f"\n合言葉の欄: あり（{how}）"
        if partial:
            detail += f"\nページが大きく、先頭の {APP_BODY_LIMIT // 1000}KB だけを見た"
        detail += "\n状態コードとタイトルだけ記録（本文は保存しない）"
        if hit and not gate:
            r.add(M, "medium", APP_TITLE + "（タイトルに社内向けらしい語）", host, f"一致した語: {'・'.join(hit)}\n" + detail,
                  "社内向けなら Project Settings → Deployment Protection → Vercel Authentication を「All Deployments」にする"
                  "（「カスタムドメイン以外を保護」や Standard Protection では <プロジェクト名>.vercel.app は保護されない）。"
                  "公開してよいページなら設定の sensitive_title_words か exclude で外す", key=f"vercel-app-open|{host}")
        else:
            r.add(M, "info", APP_TITLE, host, detail, key=f"vercel-app-open|{host}")
        if client:
            r.add(M, "high", PASS_TITLE, host,
                  "合言葉の欄がある／入力値を固定の文字列と直接比べるスクリプトがある／暗号化・ハッシュの痕跡が無い\n"
                  "合言葉も守りたい中身もHTMLに入ったまま配信されている可能性が高い（合言葉の値は記録しない）",
                  "照合をサーバー側に移す（Vercel の Deployment Protection・サーバー側の認証）。"
                  "HTMLに入っていた合言葉と中身は公開済みとして扱い、合言葉は変える", key=f"client-pass|{host}")
        elif partial or (s and not gate and not hashed):
            unread.append(host)  # 外部スクリプト・読み切れない大きさ・固定の文字列との比較と暗号化の痕跡が両方ある、など
    r.cov(M, f"Vercel {slug} 本番URL（.vercel.app）", "ok",
          f"{len(apps)}件: 認証なしで開く {count['open']} / 保護あり {count['protected']} / 別の場所へ転送 {count['redirect']} / デプロイなし {count['gone']}")
    reasons = {"challenge": ("skip", "Vercel の自動アクセス対策に当たった（回避しない）"), "limit": ("skip", budget.why()), "error": ("error", "応答を取れない・転送が続く")}
    for state, hosts in unknown.items():
        status, why = reasons[state]
        r.cov(M, f"Vercel {slug} 本番URL 未確認: {why}", status, _names(hosts), blocks=[("", "=" + h) for h in hosts])
    if unread:
        r.cov(M, f"Vercel {slug} 画面内の合言葉 未確認", "skip", "合言葉の照合の方法を読み取れない（外部スクリプト・大きすぎるページなど）: " + _names(unread),
              blocks=[("合言葉", "=" + h) for h in unread])


def _names(hosts: list[str]) -> str:
    return f"{len(hosts)}件: " + ", ".join(hosts[:30]) + (" ほか" if len(hosts) > 30 else "")


def page_title(doc: str) -> str:
    m = re.search(r"<title\b[^>]{0,200}>", doc, re.I)
    if not m:
        return ""
    close = _TITLE_CLOSE.search(doc, m.end(), m.end() + 2000)
    return " ".join(html.unescape(doc[m.end():close.start()] if close else doc[m.end():m.end() + 200]).split())[:80]


# ---------------- 画面内だけの合言葉 ----------------
# ここの正規表現は、外から取ってきた大きなHTMLに当てる。後戻りで極端に遅くならないよう、
# 繰り返しには上限を付け、識別子の並びは後戻りしない書き方（(?>…)）にしてある。

def _q(name: str) -> str:
    """3〜64文字の文字列リテラル。"""
    return rf"""(?P<{name}>"[^"\\\n]{{3,64}}"|'[^'\\\n]{{3,64}}'|`[^`\\\n$]{{3,64}}`)"""


_S = r"\s{0,20}"
_CMP = r"(?:===?|!==?)"
_PASSISH = r"(?:pass|pwd|secret|aikotoba)"
_HAS_PASSISH = rf"(?=[\w$.]{{0,60}}?{_PASSISH})"  # この先の識別子の並びに、合言葉らしい語がある
_PW_WORD = r"(?:合言葉|あいことば|パスワード|暗証|pass(?:word|code|phrase)|aikotoba)"
# 合言葉の欄: type=password の入力欄、名前や説明に合言葉らしい語がある入力欄、合言葉らしいラベル
_INPUT_OPEN = re.compile(r"<input\b", re.I)
_PW_ATTR = re.compile(rf"""\btype\s?=\s?["']?password\b|\b(?:name|id|placeholder|aria-label)\s?=\s?["'][^"'>]{{0,60}}{_PW_WORD}""", re.I)
_PW_OTHER = re.compile(rf"""<label\b[^>]{{0,300}}>[^<]{{0,80}}{_PW_WORD}|\btype\s?[=:]\s?["']password["']""", re.I)
_TITLE_CLOSE = re.compile(r"</title", re.I)
_SCRIPT_OPEN = re.compile(r"<script\b", re.I)
_SCRIPT_CLOSE = re.compile(r"</script", re.I)
_DATA_SCRIPT = re.compile(r"""\btype\s?=\s?["']?(?:application/(?:ld\+)?json|importmap|text/(?:x-)?template|text/html|text/plain)""", re.I)
_HANDLER = re.compile(r"""\bon[a-z]{2,20}\s?=\s?(?:"([^"]{0,2000})"|'([^']{0,2000})')""", re.I)
# 暗号化・ハッシュのAPIやライブラリの名前（「decrypt」のような一般の語だけでは痕跡とみなさない）
_CRYPTO = re.compile(r"crypto\.subtle|CryptoJS|crypto-js|\bsjcl\b|\bsha-?(?:1|256|384|512)\b|\bmd5\b|bcrypt|pbkdf2|argon2|scrypt|\bAES-(?:GCM|CBC|CTR)\b|\.digest\(|importKey|deriveKey|staticrypt", re.I)
_COMPARE = [
    # 入力欄の値（.value）を固定の文字列と比べる
    re.compile(rf"\.value(?:\s?\.\s?(?:trim|toLowerCase|toUpperCase)\s?\(\s?\)){{0,3}}{_S}{_CMP}{_S}{_q('lit')}"),
    re.compile(rf"{_q('lit')}{_S}{_CMP}{_S}(?>[\w$.]{{1,60}})(?<=\.value)"),
    # 合言葉らしい名前の変数を固定の文字列と比べる
    re.compile(rf"(?i)(?<![\w$.]){_HAS_PASSISH}(?>[\w$.]{{1,80}})(?:\(\s?\))?{_S}{_CMP}{_S}{_q('lit')}"),
    re.compile(rf"(?i){_q('lit')}{_S}{_CMP}{_S}{_HAS_PASSISH}"),
]
# 合言葉らしい名前の定数に固定の文字列を入れている（あとで入力値と比べていれば兆候とみなす）
_NAMED = re.compile(rf"(?i)\b(?:const|let|var)\s{{1,5}}{_HAS_PASSISH}(?P<name>(?>[\w$]{{1,80}})){_S}={_S}\[?{_S}{_q('lit')}")
# 比べていても合言葉ではない、よくある文字列
_NOT_SECRET = {"password", "text", "hidden", "string", "undefined", "object", "function", "number", "boolean", "true", "false", "null",
               "none", "block", "submit", "click", "enter", "escape", "keydown", "keyup", "keypress", "get", "post", "other", "all"}


def _scripts(doc: str) -> list[tuple[str, str]]:
    """<script> の (属性, 中身) の一覧。前から順に1回だけ走査する。"""
    out, pos = [], 0
    while len(out) < 500:
        m = _SCRIPT_OPEN.search(doc, pos)
        gt = doc.find(">", m.end()) if m else -1
        if gt < 0:
            break
        close = _SCRIPT_CLOSE.search(doc, gt)
        out.append((doc[m.end():gt][:2000], doc[gt + 1:close.start() if close else len(doc)]))
        if not close:
            break
        pos = close.end()
    return out


def _has_password_field(doc: str) -> bool:
    if _PW_OTHER.search(doc):
        return True
    pos = 0
    while m := _INPUT_OPEN.search(doc, pos):  # 入力欄のタグを前から順に1つずつ見る（位置は必ず進む）
        gt = doc.find(">", m.end(), m.end() + 2000)
        pos = gt if gt >= 0 else m.end() + 2000
        if _PW_ATTR.search(doc, m.end(), pos):
            return True
    return False


def client_password_signs(doc: str) -> dict | None:
    """画面内だけで照合している合言葉らしさ。合言葉の欄が無ければ None。
    合言葉の値は取り出さず、兆候の有無（真偽）だけを返す。HTMLに直接書かれたスクリプトだけを見る。"""
    if not _has_password_field(doc):
        return None
    scripts = _scripts(doc)
    inline, external = [], False
    for attrs, body in scripts:
        if re.search(r"\bsrc\s?=", attrs, re.I):
            external = True
        elif not _DATA_SCRIPT.search(attrs):
            inline.append(body)
    inline += [a or b for a, b in _HANDLER.findall(doc)]
    js = "\n".join(inline)  # ページ全体を読む量に上限があるので、ここでは切らない（切ると「スクリプトなし」と取り違える）
    compare = any(m.group("lit")[1:-1].lower() not in _NOT_SECRET for pat in _COMPARE for m in pat.finditer(js))
    names = list(dict.fromkeys(m.group("name") for m in _NAMED.finditer(js)))[:20]
    if not compare and names:
        alt = "|".join(map(re.escape, names))
        compare = bool(re.search(rf"{_CMP}{_S}(?:{alt})(?![\w$])|(?<![\w$.])(?:{alt}){_S}(?:{_CMP}|\.\s?includes\s?\()", js))
    crypto = bool(_CRYPTO.search(js) or _CRYPTO.search(" ".join(attrs for attrs, _ in scripts)))
    return {"compare": compare, "crypto": crypto, "external": external, "inline": bool(js.strip())}


# ---------------- サイト ----------------

def _safe_site(host: str) -> Result:
    try:
        return _site(host)
    except Exception as e:  # noqa: BLE001  1サイトの失敗で全体を止めない
        r = Result()
        r.cov(M, host, "error", type(e).__name__)
        return r


def _site(host: str) -> Result:
    r = Result()
    base = f"https://{host}"
    # 証明書（ページ取得が失敗しても独立に見る）
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 14:
            r.add(M, "high", "SSL証明書の期限が近い", host, f"残り{days}日", "証明書を更新（自動更新が止まっていないか確認）")
        elif days < 30:
            r.add(M, "low", "SSL証明書の期限が30日以内", host, f"残り{days}日", "自動更新されるか確認")
    except ssl.SSLCertVerificationError as e:
        r.add(M, "high", "SSL証明書が不正（期限切れ・ドメイン不一致など）", host, str(e)[:200], "証明書を正しく発行し直す")
    except Exception as e:  # noqa: BLE001
        r.cov(M, f"{host} 証明書", "error", str(e)[:150], blocks=[("SSL証明書", host)])

    status, headers, body, final = _get(base)
    if status is None:
        r.cov(M, host, "error", body.decode(errors="ignore")[:150])
        return r
    if status >= 500 or status in (401, 403, 404):
        r.cov(M, host, "skip", f"HTTP {status}")

    # HTTP → HTTPS
    s2, h2, _, _ = _get(f"http://{host}", follow=False)
    loc = (h2 or {}).get("Location", "") if h2 else ""
    if s2 and not (300 <= s2 < 400 and loc.startswith("https://")):
        r.add(M, "medium", "http:// で開いたとき https:// に転送されない", host, f"HTTP {s2}", "HTTPSへの強制リダイレクトを設定")

    if headers is not None and status < 400:
        h = {k.lower(): v for k, v in headers.items()}
        missing = []
        if "strict-transport-security" not in h:
            missing.append("Strict-Transport-Security")
        csp = h.get("content-security-policy", "")
        if not csp:
            missing.append("Content-Security-Policy")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            missing.append("X-Frame-Options（クリックジャッキング対策）")
        if "x-content-type-options" not in h:
            missing.append("X-Content-Type-Options")
        if missing:
            r.add(M, "low", "セキュリティヘッダーが不足", host, "不足: " + ", ".join(missing),
                  "vercel.json / next.config の headers に追加（LPならCSPは report-only から始める）", key=f"hdr|{host}")
        for k in ("server", "x-powered-by"):
            if re.search(r"\d+\.\d+", h.get(k, "")):
                r.add(M, "low", f"{k} ヘッダーでソフトウェアのバージョンが見える", host, h[k], "バージョン表記を消す")
        for ck in headers.get_all("Set-Cookie") or []:
            name = ck.split("=", 1)[0]
            attrs = {a.strip().split("=", 1)[0].lower() for a in ck.split(";")[1:]}
            lack = [f for f in ("secure", "httponly") if f not in attrs]
            if lack and not name.startswith(("_ga", "_gcl", "_fbp")):
                r.add(M, "low", f"Cookie {name} に {'/'.join(lack)} 属性がない", host, "", "セッション系Cookieは Secure; HttpOnly; SameSite=Lax を付ける")

    # 露出してはいけないファイル（SPAは何にでも200を返すので中身で判定する）
    probes = {
        "/.git/HEAD": lambda b: b.startswith(b"ref:") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None,
        "/.git/config": lambda b: b"[core]" in b,
        "/.env": lambda b: _looks_env(b),
        "/.env.local": lambda b: _looks_env(b),
        "/.env.production": lambda b: _looks_env(b),
        "/.DS_Store": lambda b: b[:8] == b"\x00\x00\x00\x01Bud1",
    }
    for path, test in probes.items():
        st, _, b, _ = _get(base + path, follow=False, limit=2048)
        if st == 200 and test(b):
            sev = "medium" if path == "/.DS_Store" else "critical"
            r.add(M, sev, f"公開してはいけないファイルが見える: {path}", host, base + path,
                  "デプロイ対象から除外（.vercelignore 等）し、.env/.git なら中のキーをすぐローテーション")
    return r


def _looks_env(b: bytes) -> bool:
    if b.lstrip()[:1] in (b"<", b"{"):
        return False
    lines = [l for l in b.decode(errors="ignore").splitlines() if l.strip() and not l.startswith("#")]
    return bool(lines) and sum(bool(re.match(r"^[A-Z0-9_]+=", l)) for l in lines) >= max(1, len(lines) // 2)
