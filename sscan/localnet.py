"""Mac のネットワークまわり（mac モジュールの一部）。

1. 自分以外（root など）のプロセスが開けている待ち受けポート
   lsof は sudo なしだと自分のプロセスしか見えない。このMac自身のLANアドレスへ、決まったポートに
   接続できるかだけを確かめる（つなぐだけで何も送らない）。
2. ローカルの中継プログラム（Clash / mihomo 系）の制御口
   常駐の起動引数と設定ファイルから制御口を見つけ、GET で 認証の有無・CORS・allow-lan を確かめる。

接続する相手はこのMac自身のアドレスだけ（接続の前に、そのアドレスへ bind できることを確かめる）。
制御口へは GET だけを送り、設定は変えない。起動引数・設定ファイルの値（制御口のアドレス・secret）は記録しない
（既定ポートの探索で見つけた制御口だけは、こちらで探したポート番号を表示する）。
見るアドレス・ポート・中継プログラムの数には上限がある。
"""
from __future__ import annotations

import http.client
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .common import Result, run

M = "mac"
LAUNCH_DIRS = [Path.home() / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
MAX_PROBE_PORTS = 512
MAX_IPS = 8
MAX_RELAYS = 16
DEFAULT_PROBE_PORTS = ["7890-7899", 1080, 1087, 3128, 8080, 8118, 8888, 8889, 9090, 9097, 3000, 5173, 8000]
DEFAULT_CTL_PORTS = [9090, 9097]
# 中継（プロキシ）の既定でよく使われるポート。開いていたら重要度を上げる
RELAY_PORTS = {**{p: "中継でよく使われるポート" for p in range(7890, 7900)},
               1080: "SOCKS", 1087: "中継でよく使われるポート", 3128: "HTTPプロキシ", 8118: "HTTPプロキシ",
               9090: "中継の制御口でよく使われるポート", 9097: "中継の制御口でよく使われるポート"}
PROBE_ORIGIN = "https://origin-check.invalid"  # CORS の応答を見るためだけの、実在しない呼び出し元
CONF_PORT_KEYS = ("mixed-port", "port", "socks-port", "redir-port", "tproxy-port")
LAN_TITLE = "自分以外のプロセス（root など）が外部から接続を受け付けるポート"
LAN_ITEM = "LAN側の待ち受け（自分以外のプロセス）"
RELAY = "中継プログラム"
RELAY_ITEM = RELAY + "（Clash / mihomo 系）"


def scan(r: Result, c: dict, own_exposed: set[str], load_plist) -> None:
    """mac.scan から呼ぶ。own_exposed は lsof で見えた「自分のプロセスが外向きに開けているポート」。"""
    ips = local_ipv4()[:MAX_IPS]
    relay_ports: dict[int, str] = {}
    # 設定で止めた検査も「確認していない」と残す（止めただけで、前回の指摘が「解消」にならないように）
    if c.get("relay_check", True):
        relay_ports = relays(r, c, ips, load_plist)
    else:
        r.cov(M, RELAY_ITEM, "skip", "設定で止めている（relay_check = false）", blocks=[(RELAY, "")])
    if c.get("lan_probe", True):
        lan_ports(r, c, ips, own_exposed, relay_ports)
    else:
        r.cov(M, LAN_ITEM, "skip", "設定で止めている（lan_probe = false）", blocks=[(LAN_TITLE, "")])


# ---------------- このMac自身のアドレスと接続確認 ----------------

def is_local(ip: str) -> bool:
    """そのIPv4アドレスがこのMac自身のものか。bind できるのは自分に付いているアドレスだけ。"""
    try:
        socket.inet_aton(ip)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((ip, 0))
        return True
    except OSError:
        return False


def local_ipv4() -> list[str]:
    """このMacに付いているIPv4アドレス（ループバックとリンクローカルを除く）。"""
    _, out, _ = run(["ifconfig", "-a"], 10)
    ips: list[str] = []
    for ip in re.findall(r"^\s+inet (\d+\.\d+\.\d+\.\d+)", out, re.M):
        if not ip.startswith(("127.", "169.254.")) and ip not in ips and is_local(ip):
            ips.append(ip)
    return ips


def is_open(ip: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def expand_ports(spec) -> tuple[list[int], bool]:
    """[7890, "7890-7899"] のような指定をポート番号の一覧にする。戻り値は (一覧, 上限で省いた分があるか)。"""
    out: set[int] = set()
    more = False
    for x in spec or []:
        m = re.fullmatch(r"\s*(\d{1,5})\s*(?:-\s*(\d{1,5}))?\s*", str(x))
        if not m:
            continue
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        a, b = max(1, min(a, b)), min(max(a, b), 65535)
        if b - a + 1 > MAX_PROBE_PORTS:
            more, b = True, a + MAX_PROBE_PORTS - 1
        out.update(range(a, b + 1))
    return sorted(out)[:MAX_PROBE_PORTS], more or len(out) > MAX_PROBE_PORTS


def parse_ports(spec) -> list[int]:
    return expand_ports(spec)[0]


def lan_ports(r: Result, c: dict, ips: list[str], own_exposed: set[str], relay_ports: dict[int, str]) -> None:
    if not ips:
        r.cov(M, LAN_ITEM, "skip", "LANのIPv4アドレスが無い（ネットワーク未接続）", blocks=[(LAN_TITLE, "")])
        return
    listed, more = expand_ports(c.get("probe_ports", DEFAULT_PROBE_PORTS))
    merged = sorted(relay_ports) + [p for p in listed if p not in relay_ports]  # 中継の受け口を先に
    ports = merged[:MAX_PROBE_PORTS]
    if more or len(merged) > len(ports):  # 省いたポートに前回の指摘があっても「解消」にしない
        r.cov(M, LAN_ITEM + "（上限超過）", "skip", f"指定が多く、{MAX_PROBE_PORTS}ポートを超える分は確かめていない（設定の probe_ports を絞る）",
              blocks=[(LAN_TITLE, "")])
    pairs = [(ip, p) for ip in ips for p in ports]
    with ThreadPoolExecutor(max_workers=32) as ex:
        opened = {p for (_, p), ok in zip(pairs, ex.map(lambda x: is_open(*x), pairs)) if ok}
    for port in sorted(opened):
        if str(port) in own_exposed:
            continue  # 自分のプロセスの分は lsof の結果（プロセス名つき）で指摘済み
        name = relay_ports.get(port) or RELAY_PORTS.get(port)
        sev = "high" if port in relay_ports else "medium" if name else "low"
        detail = ("このMacのLAN側アドレスで接続できた。lsof で見える自分のプロセスの待ち受けには無いので、ほかのユーザー（root など）のプロセスが開けている\n"
                  "ファイアウォールが受信を許可していれば、同じネットワークの他の端末から届く")
        if name:
            detail += "\n中継の受け口が外から使えると、このMacの中だけで使うはずのサービス（127.0.0.1）にも届く"
        r.add(M, sev, LAN_TITLE + f" {port}" + (f"（{name}）" if name else ""), f"tcp/{port}", detail,
              f"sudo lsof -nP -iTCP:{port} -sTCP:LISTEN で持ち主を確かめる。中継プログラムなら allow-lan を false（bind-address を 127.0.0.1）に、不要な常駐なら止める",
              key=f"lan-port|{port}")
    r.cov(M, LAN_ITEM, "ok", f"自分のアドレス{len(ips)}件 × {len(ports)}ポートに接続を試した（一覧は設定の probe_ports）")


# ---------------- 中継プログラム（Clash / mihomo 系）----------------

def flag(args: list[str], *names: str) -> str | None:
    """Go の flag 形式（-name 値 / --name 値 / -name=値）から値を取る。無ければ None。"""
    pat = re.compile(r"-{1,2}(?:%s)(?:=(.*))?" % "|".join(map(re.escape, names)), re.S)
    for i, a in enumerate(args):
        m = pat.fullmatch(a)
        if m:
            return m.group(1) if m.group(1) is not None else (args[i + 1] if i + 1 < len(args) else "")
    return None


def parse_addr(s: str) -> tuple[str, int] | None:
    """"127.0.0.1:9090" ":9090" "[::]:9090" → (ホスト, ポート)。全アドレスで待ち受ける指定はホストを "*" にする。"""
    m = re.fullmatch(r"\[?([^\]\s]*?)\]?:(\d{1,5})", (s or "").strip().strip("'\""))
    if not m or not 0 < int(m.group(2)) < 65536:
        return None
    host = m.group(1).lower()
    return ("*" if host in ("", "0.0.0.0", "*", "::") else "127.0.0.1" if host in ("localhost", "::1") else host), int(m.group(2))


def read_conf(path: Path) -> dict | None:
    """Clash / mihomo 形式の設定から、最上位の数項目だけ読む。secret は「あるか」だけを見て値は持たない。
    中継の設定に見えなければ None。"""
    try:
        if not path.is_file() or path.stat().st_size > 20_000_000:
            return None
        text = path.read_text(errors="ignore")
    except OSError:
        return None
    top: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"([A-Za-z][\w-]{0,40}) ?:", line)  # 行頭から始まる「キー:」だけ（字下げされた下の階層は見ない）
        if m:
            top[m.group(1)] = line[m.end():m.end() + 300].split(" #")[0].strip().strip("'\"")
    if "external-controller" not in top and not ({"mixed-port", "socks-port"} & top.keys() and {"proxies", "proxy-groups", "allow-lan"} & top.keys()):
        return None
    ports = {int(top[k]): f"中継の受け口（{k}）" for k in CONF_PORT_KEYS if top.get(k, "").isdigit() and 0 < int(top[k]) < 65536}
    return {"ctl": parse_addr(top.get("external-controller", "")), "secret": bool(top.get("secret")),
            "allow_lan": top.get("allow-lan", "").lower() == "true", "bind": top.get("bind-address", "*").lower() or "*", "ports": ports}


def find_relays(load_plist) -> list[dict]:
    """常駐（LaunchAgents / LaunchDaemons）の起動引数から中継プログラムを探す。
    プログラム名は当てにしない（別名で入っていることがある）。制御口の指定か、中継の形をした設定ファイルで見分ける。"""
    found = []
    for d in LAUNCH_DIRS:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.plist")):
            data = load_plist(p)
            if data is None:
                continue  # 読めない plist は常駐の棚卸し側で「確認できなかった」に入る
            args = [str(a) for a in (data.get("ProgramArguments") or [data.get("Program") or ""])]
            ext, conf_dir, conf_file = flag(args, "ext-ctl"), flag(args, "d"), flag(args, "f")
            named = bool(re.search(r"(?i)clash|mihomo", Path(args[0]).name if args else ""))
            path = None
            if conf_file and conf_file.lower().endswith((".yaml", ".yml")):
                path = Path(conf_file) if conf_file.startswith("/") else Path(conf_dir or "/") / conf_file
            elif conf_dir and conf_dir.startswith("/"):
                path = Path(conf_dir) / "config.yaml"
            conf = read_conf(path) if path else None
            if ext is None and conf is None and not named:
                continue
            found.append({
                "label": str(data.get("Label", p.stem)), "target": str(p),
                "root": d.name == "LaunchDaemons" and str(data.get("UserName", "root")) == "root",
                "ctl": parse_addr(ext) if ext is not None else (conf or {}).get("ctl"),
                "conf": conf, "conf_missing": path is not None and conf is None,
            })
    return found


def ctl_get(host: str, port: int, path: str):
    """制御口へ GET を1回。環境のプロキシ設定は通さない（http.client は直接つなぐ）。
    状態コードは、つながらない・HTTPではないとき None、つながったのに時間内に応答が無いとき 0。"""
    conn = http.client.HTTPConnection(host, port, timeout=3)
    try:
        conn.request("GET", path, headers={"Origin": PROBE_ORIGIN, "Accept": "application/json", "User-Agent": "security-scan"})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read(262144)
    except TimeoutError:
        return 0, {}, b""
    except (OSError, http.client.HTTPException):
        return None, {}, b""
    finally:
        conn.close()


def is_version(body: bytes) -> bool:
    """Clash / mihomo 系の /version の応答か（ほかのサービスの 200 と取り違えないため）。"""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(data, dict) and isinstance(data.get("version"), str) and set(data) <= {"version", "meta", "premium"}


def runtime_conf(body: bytes) -> dict | None:
    """GET /configs の応答から allow-lan・bind-address・受け口のポートだけを取り出す。ほかの項目は捨てる。"""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or "allow-lan" not in data:
        return None
    ports = {data[k]: f"中継の受け口（{k}）" for k in CONF_PORT_KEYS if isinstance(data.get(k), int) and 0 < data[k] < 65536}
    return {"allow_lan": data.get("allow-lan") is True, "bind": str(data.get("bind-address") or "*").lower(), "ports": ports}


def _loopback(bind: str) -> bool:
    return bind.startswith("127.") or bind in ("localhost", "::1")


def relays(r: Result, c: dict, ips: list[str], load_plist) -> dict[int, str]:
    """中継プログラムの制御口を確かめる。戻り値は、設定から分かった受け口のポート（LAN側の接続確認に足す）。"""
    found = find_relays(load_plist)
    known = {x["ctl"][1] for x in found if x["ctl"]}
    unknown = False
    for port in parse_ports(c.get("relay_controller_ports", DEFAULT_CTL_PORTS))[:MAX_RELAYS]:
        # 常駐の引数に出てこない（アプリが直接起動する）中継も、既定の制御口ポートなら見つけられる
        if port in known:
            continue
        name = f"既定ポートの制御口 tcp/{port}"
        status, _, body = ctl_get("127.0.0.1", port, "/version")
        if is_version(body):
            found.append({"label": name, "target": name, "root": False, "ctl": ("127.0.0.1", port), "conf": None, "conf_missing": False, "by_port": True})
        elif status == 0 or status in (401, 403, 429) or (status or 0) >= 500:
            # 認証つき・エラー・無応答。制御口かもしれないが中を見られないので、前回の指摘を「解消」にしない
            unknown = True
            why = "つながるが時間内に応答が無い" if status == 0 else f"HTTP {status} を返す"
            r.cov(M, f"{RELAY} {name}", "skip", f"{why}（中継プログラムの制御口かどうか、allow-lan が有効かは確認できない）", blocks=[(RELAY, "=" + name)])
    ports: dict[int, str] = {}
    for x in found[:MAX_RELAYS]:
        ports.update(_relay(r, x, ips))
    if len(found) > MAX_RELAYS:
        r.cov(M, RELAY + "（上限超過）", "skip", f"{len(found) - MAX_RELAYS}件は上限のため未確認", blocks=[(RELAY, "=" + x["target"]) for x in found[MAX_RELAYS:]])
    if not found and not unknown:
        r.cov(M, RELAY_ITEM, "ok", "常駐の起動引数と既定の制御口ポートには見つからない")
    return ports


def _relay(r: Result, x: dict, ips: list[str]) -> dict[int, str]:
    tgt, conf = x["target"], x["conf"]
    item = f"{RELAY} {x['label']}"
    blocks = [(RELAY, "=" + tgt)]
    where = "制御口のアドレスは起動引数・設定ファイルにある（値は記録しない）" if not x.get("by_port") else "既定の制御口ポートで見つけた"
    ports = dict((conf or {}).get("ports", {}))
    unauth, run_conf, notes = False, None, []

    if not x["ctl"]:
        r.cov(M, item, "skip", "制御口のアドレスを起動引数・設定ファイルから特定できない（TCP以外の制御口か、設定を読めない）", blocks=blocks)
    else:
        host, port = x["ctl"]
        probe = "127.0.0.1" if host == "*" else host
        if not is_local(probe):
            r.cov(M, item, "skip", "制御口のアドレスがこのMacのものではないため接続しない", blocks=blocks)
        else:
            status, headers, body = ctl_get(probe, port, "/version")
            acao = headers.get("access-control-allow-origin", "")
            if not status:
                r.cov(M, item, "skip", "制御口から応答が無い（止まっている可能性）", blocks=blocks)
            elif status in (401, 403):
                notes.append("制御口は認証あり")
            elif status == 200 and is_version(body):
                unauth = True
                on_lan = not _loopback(probe) or any(is_version(ctl_get(ip, port, "/version")[2]) for ip in ips if ip != probe)
                lines = ["GET /version が認証なしで 200 を返した（応答の中身は記録しない）"]
                if on_lan:
                    lines.append("LAN側のアドレスでも応答した。同じネットワークの他の端末から操作できる")
                if x["root"]:
                    lines.append("root 権限で動いている。制御口からは設定を書き換えられるため、悪用されたときの影響が大きい")
                r.add(M, "critical" if on_lan else "high" if x["root"] else "medium", RELAY + "の制御口が認証なしで開いている", tgt,
                      "\n".join(lines + [where]),
                      "設定ファイルに secret（長い乱数）を入れ、external-controller を 127.0.0.1 に限る。使っていない中継プログラムなら常駐ごと止める",
                      key=f"relay-noauth|{tgt}")
                st2, _, body2 = ctl_get(probe, port, "/configs")
                run_conf = runtime_conf(body2) if st2 == 200 else None
            else:
                r.cov(M, item, "skip", f"制御口らしい応答ではない（HTTP {status}）", blocks=blocks)
            if acao in ("*", PROBE_ORIGIN) and (unauth or notes):
                r.add(M, "high" if unauth else "low", RELAY + "の制御口がどのWebサイトからの呼び出しも許可している（CORS）", tgt,
                      "Access-Control-Allow-Origin がどの呼び出し元も許可している\n"
                      + ("認証も無いため、ブラウザで開いたWebページのスクリプトがこのMacの制御口を呼べる" if unauth else "認証はあるので、secret が漏れない限り操作はできない")
                      + "\n" + where,
                      "external-controller-cors の allow-origins を、使う管理画面のURLだけに絞る（対応していない版は更新する）。あわせて secret を設定する",
                      key=f"relay-cors|{tgt}")

    # allow-lan: 実行中の設定（制御口が認証なしのときだけ読める）と設定ファイルの両方を見る
    if run_conf:
        ports.update(run_conf["ports"])
    sources = []
    if run_conf and run_conf["allow_lan"] and not _loopback(run_conf["bind"]):
        sources.append("実行中の設定")
    if conf and conf["allow_lan"] and not _loopback(conf["bind"]):
        sources.append("設定ファイル")
    if sources:
        reach = sorted(p for p in ports if any(is_open(ip, p) for ip in ips))
        r.add(M, "high" if reach else "medium", RELAY + "がLAN（同じWi-Fi）からの接続を受け付ける設定（allow-lan）", tgt,
              f"allow-lan が有効: {'・'.join(sources)}\n"
              + (f"LAN側のアドレスで接続できた受け口: {', '.join(f'tcp/{p}' for p in reach)}" if reach else "いまLAN側のアドレスでは接続を確認できていない（再起動やネットワークの切り替えで開く）")
              + "\n同じネットワークの他の端末がこのMacを中継に使え、Macの中だけで使うはずのサービスにも届く",
              "allow-lan を false に、bind-address を 127.0.0.1 にする（実行中の設定と設定ファイルの両方）",
              key=f"relay-lan|{tgt}")
    elif run_conf is None and conf is None:
        why = "設定ファイルを読めない" if x["conf_missing"] else "設定ファイルの場所が分からない"
        r.cov(M, f"{item} allow-lan", "skip", f"{why}うえ、制御口から実行中の設定も読めない", blocks=[("allow-lan", "=" + tgt)])
    if x["ctl"] and (unauth or notes):
        r.cov(M, item, "ok", "・".join(notes + ["制御口に GET で確認した"]))
    return ports
