"""DNS: 行き先が消えたサブドメインと、メールのなりすまし対策（SPF・DMARC・DKIM）・CAA。

やることは DNS の参照（dig）と、各ホストへの GET を1〜2回だけ。設定は変えない。
調べる名前は、設定の domains / hosts と [web] urls、Vercel のドメイン一覧・プロジェクトのドメイン・DNSレコード、
それに親ドメインごとの「よくある名前」を少数（設定で変えられる。空にすれば引かない）。総当たりはしない。
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from .common import WHOLE, Result, run, run_json, short_err, tool
from .web import _get, _vercel, vercel_projects

M = "dns"
SUB = "サブドメイン"


def _only(host: str) -> list:
    """そのホスト名ちょうどの指摘だけを、差分の判定から外す（似た名前のホストを巻き込まない）。"""
    return [(SUB, "=" + host)]


def _under(domain: str) -> list:
    """その親ドメインと、その下の名前の指摘を、差分の判定から外す。"""
    return [(SUB, "=" + domain), (SUB, "." + domain)]


def _mail_of(domain: str) -> list:
    """その親ドメインのメール認証の指摘を、差分の判定から外す。"""
    return [(t, "=" + domain) for t in ("DMARC", "SPF", "メール認証")]
GUESS_LABELS = ["www", "blog", "lp", "app", "api", "dev", "stg", "staging", "test", "demo", "docs", "help", "support", "shop", "store",
                "news", "info", "media", "status", "go", "link", "form", "hub", "mail", "portal", "cdn", "assets", "static", "knowledge", "recruit"]
DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "hs1", "hs2",
                  "mandrill", "resend", "zoho", "fm1", "protonmail"]
HOSTNAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}")
FAKE_NET = ipaddress.ip_network("198.18.0.0/15")  # 中継プログラムの fake-ip が返す範囲。ここが返るときアドレスの有無は当てにしない

# 行き先のサービスが「その名前のサイトは無い」と答えるときの目印: (サービス, 状態コード, ヘッダー, 本文の一部)
UNCLAIMED = [
    ("STUDIO", 404, None, re.compile(rb"storage\.googleapis\.com/studio-preview.{0,4000}project:\{id:\"\"", re.S)),
    ("GitHub Pages", 404, None, re.compile(rb"There isn't a GitHub Pages site here")),
    ("Heroku", 404, None, re.compile(rb"herokucdn\.com/error-pages/no-such-app|<title>No such app</title>")),
    ("Amazon S3", 404, None, re.compile(rb"<Code>NoSuchBucket</Code>")),
    ("Netlify", 404, None, re.compile(rb"\ANot Found - Request ID:")),
    ("Vercel", 404, ("x-vercel-error", "DEPLOYMENT_NOT_FOUND"), None),
    ("Shopify", None, None, re.compile(rb"Sorry, this shop is currently unavailable")),
    ("Fastly", None, None, re.compile(rb"Fastly error: unknown domain")),
    # Cloudflare の上で動くサービス（HubSpot など）に、その名前の登録が無いとき
    ("Cloudflare 経由のサービス", 409, None, re.compile(rb"\Aerror code: 1001")),
]
CNAME_SERVICE = {".hubspot.net": "HubSpot", ".hs-sites.com": "HubSpot", ".github.io": "GitHub Pages", ".herokuapp.com": "Heroku",
                 ".herokudns.com": "Heroku", ".amazonaws.com": "AWS", ".netlify.app": "Netlify", ".vercel-dns.com": "Vercel",
                 ".azurewebsites.net": "Azure", ".cloudapp.net": "Azure", ".trafficmanager.net": "Azure", ".myshopify.com": "Shopify",
                 ".fastly.net": "Fastly", ".studio.site": "STUDIO"}
DANGLING_FIX = ("使っていないなら DNS レコードを消す。使うなら行き先のサービスで接続し直す。"
                "放置すると、第三者が行き先のサービスで同じ名前を登録し、自分のドメイン名義のページを出せる")

DIG = None


def norm(name: str) -> str:
    """URLやホスト名の表記から、検査に使えるホスト名だけを取り出す。使えなければ空文字。"""
    h = re.sub(r"^[a-z]+://", "", str(name).strip().lower()).split("/")[0].split("@")[-1].split(":")[0].strip(".")
    return h if HOSTNAME.fullmatch(h) else ""


@lru_cache(maxsize=None)
def dig(name: str, rtype: str) -> tuple[str, tuple]:
    """1回の参照。戻り値は (状態, ((種類, 値), ...))。状態は NOERROR / NXDOMAIN / SERVFAIL など、取れなければ ERROR。"""
    if not HOSTNAME.fullmatch(name) or not rtype.isalpha():
        return "ERROR", ()
    rc, out, _ = run([DIG, "+noall", "+comments", "+answer", "+time=3", "+tries=2", name, rtype], 20)
    m = re.search(r"status: ([A-Z]+)", out)
    if rc != 0 or not m:
        return "ERROR", ()
    ans = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if line.startswith(";") or len(parts) < 5 or parts[2] != "IN":
            continue
        value = parts[4].strip()
        if parts[3] == "TXT":  # "aaa" "bbb" のように分かれた文字列をつなぐ
            value = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', value))
        ans.append((parts[3], value))
    return m.group(1), tuple(ans)


def scan(cfg: dict) -> Result:
    global DIG
    r = Result()
    c = cfg.get("dns", {})
    DIG = tool("dig")
    if not DIG:
        r.cov(M, "DNS", "skip", "dig が無い（macOS は標準で入っている。Linux は dnsutils / bind-utils を入れる）", blocks=WHOLE)
        return r
    domains = {norm(d) for d in c.get("domains", [])}
    hosts = {norm(h) for h in list(c.get("hosts", [])) + list(cfg.get("web", {}).get("urls", []))}
    explicit = set(hosts)
    attached: set[str] = set()      # 自分のVercelプロジェクトに付いているドメイン
    vercel_owned: set[str] = set()  # 自分のVercelチームのドメイン一覧にある親ドメイン
    if c.get("vercel", True) and tool("vercel"):
        _vercel_names(r, vercel_owned, hosts, attached)
        domains |= vercel_owned
    elif c.get("vercel", True):
        r.cov(M, "Vercel", "skip", "vercel CLI が無い。設定の domains / hosts だけを見る", blocks=WHOLE)
    skip = c.get("exclude", [])
    all_domains = sorted(d for d in domains if d and not any(x in d for x in skip))
    domains = all_domains[: int(c.get("max_domains", 50))]
    if len(all_domains) > len(domains):
        r.cov(M, "親ドメイン（上限超過）", "skip", f"{len(all_domains) - len(domains)}件は上限のため未確認（設定の max_domains）",
              blocks=[b for d in all_domains[len(domains):] for b in _mail_of(d)])
    hosts |= set(domains)
    if not domains and not hosts - {""}:
        r.cov(M, "DNS", "skip", "対象のドメインが無い（設定の [dns] domains に親ドメインを書くか、vercel login する）", blocks=WHOLE)
        return r

    workers = max(1, min(int(c.get("workers", 8)), 16))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        # 親ドメインごとの「よくある名前」。ワイルドカードDNSの親では、どの名前も引けてしまうので使わない
        labels = [str(x).strip().lower() for x in c.get("guess_labels", GUESS_LABELS) if str(x).strip()]
        wild = [d for d, w in zip(domains, ex.map(_wildcard, domains)) if w] if labels else []
        for d in domains if labels else []:
            if d not in wild:
                hosts |= {f"{x}.{d}" for x in labels}
        if wild:
            r.cov(M, "よくある名前（ワイルドカードDNSの親ドメイン）", "skip", f"どの名前も引けてしまうので省いた。{len(wild)}件: " + ", ".join(wild[:30]),
                  blocks=[(SUB, "." + d) for d in wild])
        all_hosts = sorted(h for h in hosts if h and not any(x in h for x in skip))
        targets = all_hosts[: int(c.get("max_hosts", 300))]
        if len(all_hosts) > len(targets):
            rest = all_hosts[len(targets):]
            r.cov(M, "サブドメイン（上限超過）", "skip", f"{len(rest)}件は上限のため未確認（設定の max_hosts）", blocks=[b for h in rest for b in _only(h)])
        budget = _Count(int(c.get("max_requests", 400)))
        mine = attached | {h for h in targets if any(h == d or h.endswith("." + d) for d in vercel_owned)}
        for sub in ex.map(lambda h: _safe(_host, h, h in explicit, h in mine, budget), targets):
            r.extend(sub)
        for sub in ex.map(lambda d: _safe(_mail, d, c.get("dkim_selectors", DKIM_SELECTORS)), domains):
            r.extend(sub)
    r.cov(M, "対象", "ok", f"親ドメイン {len(domains)}件・ホスト名 {len(targets)}件（うちDNSにあったものだけ GET で確認）")
    if budget.dropped:
        r.cov(M, "サブドメイン（リクエスト上限）", "skip", f"{len(budget.dropped)}件は GET の上限のため未確認（設定の max_requests）",
              blocks=[b for h in budget.dropped for b in _only(h)])
    return r


def _safe(fn, name: str, *args) -> Result:
    try:
        return fn(name, *args)
    except Exception as e:  # noqa: BLE001  1件の失敗で全体を止めない
        r = Result()
        r.cov(M, name, "error", type(e).__name__, blocks=_only(name) + _mail_of(name))
        return r


class _Count:
    """外へ送る GET の総数の上限。"""

    def __init__(self, total: int):
        self.left, self.dropped, self._lock = max(0, total), [], threading.Lock()

    def take(self) -> bool:
        with self._lock:
            if self.left <= 0:
                return False
            self.left -= 1
            return True

    def drop(self, host: str):
        with self._lock:
            self.dropped.append(host)


def _vercel_names(r: Result, domains: set, hosts: set, attached: set):
    """Vercel の全チームから、ドメイン一覧（親ドメイン）・プロジェクトのドメイン・Vercel DNS のレコード名を集める。API は GET だけ。"""
    teams, err = run_json(["vercel", "api", "/v2/teams"], 60)
    if not teams:
        r.cov(M, "Vercel", "error", short_err(err) + "（vercel login が必要）", blocks=WHOLE)
        return
    for t in teams.get("teams", []):
        tid, slug = t["id"], t["slug"]
        projects, err = vercel_projects(tid)
        if err:
            r.cov(M, f"Vercel {slug} プロジェクト", "error", err, blocks=WHOLE)
        for p in projects:
            for a in ((p.get("targets") or {}).get("production") or {}).get("alias") or []:
                if not a.endswith(".vercel.app"):
                    hosts.add(norm(a))
                    attached.add(norm(a))
        owned, nxt = [], None
        while True:
            data, err = _vercel("/v5/domains?limit=100" + (f"&until={nxt}" if nxt else ""), tid)
            if not data:
                r.cov(M, f"Vercel {slug} ドメイン一覧", "error", short_err(err), blocks=WHOLE)
                break
            owned += data.get("domains", [])
            nxt = (data.get("pagination") or {}).get("next")
            if not nxt:
                break
        for d in owned:
            name = norm(d.get("name", ""))
            if not name:
                continue
            domains.add(name)
            if d.get("serviceType") != "zeit.world":
                continue  # DNSレコードの一覧を読めるのは、Vercel のネームサーバーを使っているドメインだけ
            recs, err = _vercel(f"/v4/domains/{name}/records?limit=100", tid)
            if not recs:
                r.cov(M, f"{name} DNSレコード一覧", "error", short_err(err), blocks=_under(name))
                continue
            for rec in recs.get("records", []):
                if rec.get("type") in ("CNAME", "A", "AAAA", "ALIAS") and "*" not in (rec.get("name") or ""):
                    hosts.add(norm(f"{rec['name']}.{name}" if rec.get("name") else name))
            if (recs.get("pagination") or {}).get("next"):
                r.cov(M, f"{name} DNSレコード一覧", "skip", "100件を超える分は読んでいない", blocks=_under(name))
        r.cov(M, f"Vercel {slug}", "ok", f"ドメイン {len(owned)}件")


def _wildcard(domain: str) -> bool:
    st, ans = dig(f"{secrets.token_hex(6)}.{domain}", "CNAME")
    if st == "NOERROR" and ans:
        return True
    st, ans = dig(f"{secrets.token_hex(6)}.{domain}", "A")
    return st == "NOERROR" and any(not _fake(v) for t, v in ans if t == "A")


def _fake(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in FAKE_NET
    except ValueError:
        return False


def resolve(host: str) -> dict:
    """CNAME をたどって、行き先の名前が存在するか・アドレスがあるかを見る。
    存在の判定は CNAME の参照の状態（NXDOMAIN）で行う。fake-ip の環境では A の応答が当てにならないため。"""
    chain, name = [], host
    for _ in range(8):
        st, ans = dig(name, "CNAME")
        if st == "NXDOMAIN":
            return {"state": "nx", "chain": chain}
        if st != "NOERROR":
            return {"state": "error", "note": st, "chain": chain}
        nxt = [v for t, v in ans if t == "CNAME"]
        if not nxt:
            break
        name = nxt[0].rstrip(".").lower()
        chain.append(name)
        if not HOSTNAME.fullmatch(name):
            return {"state": "error", "note": "CNAME先の名前を扱えない", "chain": chain}
    st, ans = dig(name, "A")
    addrs = [v for t, v in ans if t == "A"]
    if st == "NOERROR" and not addrs:
        st, ans = dig(name, "AAAA")
        addrs = [v for t, v in ans if t == "AAAA"]
    if st not in ("NOERROR", "NXDOMAIN"):
        return {"state": "error", "note": st, "chain": chain}
    return {"state": "ok" if addrs else "noaddr", "chain": chain, "fake": any(_fake(a) for a in addrs)}


def service_of(chain: list[str]) -> str:
    return next((v for name in chain for k, v in CNAME_SERVICE.items() if name.endswith(k)), "")


def unclaimed(status: int, headers: dict, body: bytes) -> str:
    """応答が、行き先のサービスの「未接続」を示していればサービス名を返す。"""
    for name, st, hdr, pat in UNCLAIMED:
        if st is not None and status != st:
            continue
        if hdr and headers.get(hdr[0], "") != hdr[1]:
            continue
        if pat is None or pat.search(body):
            return name
    return ""


def _host(host: str, explicit: bool, mine: bool, budget: _Count) -> Result:
    r = Result()
    res = resolve(host)
    chain = res.get("chain", [])
    to = f"CNAME先: {' → '.join(chain)}" if chain else "CNAME なし（A レコード）"
    svc = service_of(chain)
    if res["state"] == "error":
        r.cov(M, host, "error", f"DNSを参照できない（{res['note']}）", blocks=_only(host))
    elif res["state"] == "nx" and not chain:
        if explicit:  # 設定に書いた名前がDNSに無い（書き間違いか、もう消した名前）
            r.cov(M, host, "skip", "DNSに無い名前", blocks=_only(host))
    elif res["state"] == "nx":
        r.add(M, "high", f"行き先が消えた{SUB}（CNAME先が名前解決できない）", host,
              f"{to}\n行き先の名前が存在しない（NXDOMAIN）" + (f"\n行き先のサービス: {svc}" if svc else ""), DANGLING_FIX, key=f"dangling|{host}")
    elif res["state"] == "noaddr":  # アドレスの無い行き先（メール用のCNAMEなど）は、それだけでは問題にしない
        if explicit:
            r.cov(M, host, "skip", "DNSに名前はあるがアドレスが無い（行き先を確認できない）", blocks=_only(host))
    elif res["state"] == "ok":
        status = None
        for url in (f"https://{host}/", f"http://{host}/"):  # 未接続の名前は証明書が合わないことが多いので http も見る
            if not budget.take():
                budget.drop(host)
                return r
            status, headers, body, _ = _get(url, follow=False, limit=16384, timeout=10)
            if status is not None:
                break
        if status is None:
            r.cov(M, host, "skip", "DNSにはあるが HTTP で応答が無い（未接続かどうか確認できない）", blocks=_only(host))
            return r
        h = {k.lower(): v for k, v in headers.items()} if headers is not None else {}
        name = unclaimed(status, h, body)
        if not name and (status == 429 or status >= 500 or h.get("x-vercel-mitigated") or h.get("cf-mitigated")):
            # 回数制限・自動アクセス対策・サーバー側のエラー。行き先に接続済みかどうかは、この応答からは分からない
            r.cov(M, host, "skip", f"HTTP {status}。行き先のサービスに接続済みかどうかを応答から判断できない", blocks=_only(host))
            return r
        if name == "Vercel" and mine:
            return r  # 自分のプロジェクトかチームのドメイン。デプロイが無いだけで、他人が登録するには所有の確認が要る
        if name:
            label = svc if svc and name.startswith("Cloudflare") else name
            # Vercel は、同じドメインをほかのチームが使っていると所有の確認を求めるので、取られる条件が限られる
            r.add(M, "medium" if name == "Vercel" else "high", f"行き先のサービスに未接続の{SUB}（{label}）", host,
                  f"{to}\nHTTP {status}・行き先のサービスが「その名前のサイトは無い」と答えている（本文は保存しない）", DANGLING_FIX, key=f"dangling|{host}")
    return r


# ---------------- メールのなりすまし対策 ----------------

def spf_all(record: str) -> str:
    """SPF の末尾の扱い。-all / ~all / ?all / +all、redirect があれば redirect、無ければ空文字。"""
    terms = record.lower().split()
    for t in terms:
        if t in ("all", "+all", "-all", "~all", "?all"):
            return "+all" if t == "all" else t
    return "redirect" if any(t.startswith("redirect=") for t in terms) else ""


def dmarc_tags(record: str) -> dict:
    return {k.strip().lower(): v.strip() for k, _, v in (part.partition("=") for part in record.split(";")) if k.strip()}


def dmarc_policy(record: str) -> str:
    """有効な DMARC の p の値（none / quarantine / reject）。p が無い・2つ以上ある・値が正しくないときは空文字。"""
    ps = [v.strip().lower() for k, _, v in (part.partition("=") for part in record.split(";")) if k.strip().lower() == "p"]
    return ps[0] if len(ps) == 1 and ps[0] in ("none", "quarantine", "reject") else ""


def _mail(domain: str, selectors: list) -> Result:
    r = Result()
    q = {"MX": dig(domain, "MX"), "TXT": dig(domain, "TXT"), "DMARC": dig(f"_dmarc.{domain}", "TXT"), "CAA": dig(domain, "CAA")}
    bad = [k for k, (st, _) in q.items() if st not in ("NOERROR", "NXDOMAIN")]
    if bad or q["TXT"][0] == "NXDOMAIN":
        why = f"DNSを参照できない（{'・'.join(bad)}）" if bad else "DNSに無いドメイン"
        r.cov(M, f"{domain} メール認証", "error" if bad else "skip", why, blocks=_mail_of(domain))
        return r
    mx = [v for t, v in q["MX"][1] if t == "MX" and v.split()[-1] != "."]
    spf = [v for t, v in q["TXT"][1] if t == "TXT" and v.lower().startswith("v=spf1")]
    dmarc = [v for t, v in q["DMARC"][1] if t == "TXT" and re.match(r"(?i)v\s?=\s?dmarc1\s*(?:;|$)", v)]
    caa = sorted({v.split('"')[1] for t, v in q["CAA"][1] if t == "CAA" and " issue" in v and v.count('"') >= 2})
    dkim, dkim_failed = [], 0
    for s in selectors:
        s = str(s).strip().lower()
        if not re.fullmatch(r"[a-z0-9-]{1,40}", s):
            continue
        st, ans = dig(f"{s}._domainkey.{domain}", "TXT")
        if st not in ("NOERROR", "NXDOMAIN"):
            dkim_failed += 1
        elif any(t == "CNAME" or (t == "TXT" and re.search(r"(?i)v=dkim1|\bk=rsa|\bp=[a-z0-9+/]{20,}", v)) for t, v in ans):
            dkim.append(s)
    sends = bool(mx or dkim)

    tags = dmarc_tags(dmarc[0]) if len(dmarc) == 1 else {}
    p = dmarc_policy(dmarc[0]) if len(dmarc) == 1 else ""
    if not p:
        fix = ("_dmarc に v=DMARC1; p=none; rua=mailto:… を入れて届いたレポートを確かめ、問題が無ければ p=quarantine → p=reject に上げる。"
               "メールを送らないドメインは最初から p=reject でよい")
        if dmarc:
            r.add(M, "medium" if sends else "low", "DMARC のレコードが無効（なりすましメールを受信側が止められない）", domain,
                  "レコードが複数ある" if len(dmarc) > 1 else "p= が無い・2つ以上ある・値が none / quarantine / reject のどれでもない", fix, key=f"dmarc|{domain}")
        else:
            r.add(M, "medium" if sends else "low", "DMARC が無い（なりすましメールを受信側が止められない）", domain,
                  "_dmarc のTXTレコードが無い", fix, key=f"dmarc|{domain}")
        policy = "無効" if dmarc else "なし"
    else:
        policy = f"p={p}" + ("" if tags.get("rua") else "・レポート先（rua）なし")
        if p == "none":
            r.add(M, "low", "DMARC が p=none（なりすましを見つけても配信される）", domain, policy,
                  "レポート（rua）で正規の送信元が SPF / DKIM を通っているのを確かめてから、p=quarantine → p=reject に上げる", key=f"dmarc|{domain}")
    end = spf_all(spf[0]) if len(spf) == 1 else ""
    if len(spf) > 1:
        r.add(M, "medium", "SPF のレコードが複数ある（無効として扱われる）", domain, f"{len(spf)}件", "v=spf1 のTXTレコードを1つにまとめる", key=f"spf|{domain}")
    elif not spf and mx:  # DKIM だけがあるドメインは、送信サービスがサブドメインで SPF を持つ構成が多いので指摘しない
        r.add(M, "medium", "メールを送るドメインに SPF が無い", domain, "v=spf1 のTXTレコードが無い（MX があるのでメールに使っているとみなした）",
              "使っている送信サービスの include を入れた v=spf1 … ~all を登録する", key=f"spf|{domain}")
    elif end == "+all":
        r.add(M, "high", "SPF がどの送信元も許可している（+all）", domain, "", "末尾を ~all か -all にする", key=f"spf|{domain}")
    elif spf and end in ("", "?all"):
        r.add(M, "low", "SPF の末尾が弱い（all が無い、または ?all）", domain, end or "all なし", "末尾を ~all か -all にする", key=f"spf|{domain}")
    r.add(M, "info", "メール認証とCAAの状態", domain,
          f"MX: {'あり' if mx else 'なし'}\nSPF: {('あり（' + (end or 'all なし') + '）') if len(spf) == 1 else ('複数' if spf else 'なし')}\nDMARC: {policy}\n"
          f"DKIM: {('セレクタ ' + ', '.join(dkim)) if dkim else '参照できなかった' if dkim_failed else '代表的なセレクタでは見つからない（独自の名前なら見えない）'}\n"
          f"CAA: {('発行を許可 ' + ', '.join(caa)) if caa else 'なし（どの認証局でも証明書を発行できる）'}", key=f"mail-auth|{domain}")
    if dkim_failed:  # DKIM の有無で DMARC の重要度が変わるので、参照できなかった回は差分の判定から外す
        r.cov(M, f"{domain} メール認証", "error", f"DKIM のセレクタ {dkim_failed}件を参照できない", blocks=_mail_of(domain))
    else:
        r.cov(M, f"{domain} メール認証", "ok")
    return r
