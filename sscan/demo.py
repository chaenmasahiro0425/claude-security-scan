"""--demo 用の見本データ。実在しない会社・アカウント・リポジトリだけを使う。"""
from __future__ import annotations

from .common import Result

NEW_KEYS = {"launch|/Library/LaunchDaemons/com.example.helper.plist", "leak|demo|stripe", "gh-2fa|example-inc",
            "client-pass|example-status-board.vercel.app", "dangling|docs.example.com"}


def result() -> Result:
    r = Result()
    a = r.add
    a("mac", "high", "常駐プログラム: com.example.helper", "/Library/LaunchDaemons/com.example.helper.plist",
      "root権限で動く常駐なのに、起動するプログラムがユーザー権限で書き換えられる場所にある\n起動: ~/.config/example/helper（引数は記録しない）",
      "心当たりがなければ launchctl bootout で止めてから plist を隔離する", key="launch|/Library/LaunchDaemons/com.example.helper.plist")
    a("mac", "high", "ファイアウォールがオフ", "このMac", "Firewall is disabled. (State = 0)", "システム設定 → ネットワーク → ファイアウォール をオンにする")
    a("mac", "low", "外部から接続を受け付けるポート 3000", "tcp/3000", "プロセス: node", "開発サーバーは 127.0.0.1 にバインドする")
    a("mac", "high", "自分以外のプロセス（root など）が外部から接続を受け付けるポート 7890（中継の受け口（mixed-port））", "tcp/7890",
      "このMacのLAN側アドレスで接続できた。lsof で見える自分のプロセスの待ち受けには無いので、ほかのユーザー（root など）のプロセスが開けている",
      "sudo lsof -nP -iTCP:7890 -sTCP:LISTEN で持ち主を確かめる。中継プログラムなら allow-lan を false に", key="lan-port|7890")
    a("mac", "high", "中継プログラムの制御口が認証なしで開いている", "/Library/LaunchDaemons/com.example.relay.plist",
      "GET /version が認証なしで 200 を返した（応答の中身は記録しない）\nroot 権限で動いている。制御口からは設定を書き換えられるため、悪用されたときの影響が大きい",
      "設定ファイルに secret（長い乱数）を入れ、external-controller を 127.0.0.1 に限る", key="relay-noauth|/Library/LaunchDaemons/com.example.relay.plist")
    a("mac", "high", "中継プログラムがLAN（同じWi-Fi）からの接続を受け付ける設定（allow-lan）", "/Library/LaunchDaemons/com.example.relay.plist",
      "allow-lan が有効: 実行中の設定・設定ファイル\nLAN側のアドレスで接続できた受け口: tcp/7890",
      "allow-lan を false に、bind-address を 127.0.0.1 にする", key="relay-lan|/Library/LaunchDaemons/com.example.relay.plist")
    a("repos", "critical", "コミット履歴に秘密情報らしき文字列: stripe-access-token", "~/dev/shop-demo  (example-inc/shop-demo・公開)",
      "2箇所（値は伏せ字）\nsrc/pay.ts:12 (3f2a91c)\n.env.local:4 (8bd0e17)",
      "①そのキーを発行元で無効化・再発行 ②偽値なら .gitleaksignore に登録 ③公開リポなら履歴からの除去も検討", key="leak|demo|stripe")
    a("repos", "high", ".env ファイルがgitに登録されている", "~/dev/landing  (example-inc/landing)", ".env", "git rm --cached で追跡を外し .gitignore に追加")
    a("repos", "high", "依存パッケージに既知の脆弱性", "~/dev/admin-panel  (example-inc/admin-panel)",
      "23件（critical:2 / high:9 / medium:12）\nnext@14.1.0: GHSA-xxxx（見本）", "npm audit fix 等で更新し、動作確認してからPR")
    a("github", "high", "組織で2段階認証が必須になっていない", "example-inc", "", "Settings → Authentication security で必須化", key="gh-2fa|example-inc")
    a("github", "high", "2段階認証を設定していないメンバー", "example-inc / taro-sample", "", "本人に2FA設定を依頼する")
    a("web", "critical", "公開してはいけないファイルが見える: /.env", "lp.example.com", "https://lp.example.com/.env",
      "デプロイ対象から除外し、中のキーをすぐローテーション")
    a("web", "low", "セキュリティヘッダーが不足", "www.example.com", "不足: Content-Security-Policy", "vercel.json の headers に追加")
    a("web", "high", "画面内だけで照合している合言葉の兆候", "example-status-board.vercel.app",
      "合言葉の欄がある／入力値を固定の文字列と直接比べるスクリプトがある／暗号化・ハッシュの痕跡が無い\n合言葉も守りたい中身もHTMLに入ったまま配信されている可能性が高い（合言葉の値は記録しない）",
      "照合をサーバー側に移す。HTMLに入っていた合言葉と中身は公開済みとして扱い、合言葉は変える", key="client-pass|example-status-board.vercel.app")
    a("web", "medium", "認証なしで開く .vercel.app の本番URL（タイトルに社内向けらしい語）", "example-status-board.vercel.app",
      "一致した語: 社内\nタイトル:「受講状況ボード（社内用）」\n保護設定: カスタムドメイン以外を保護\n合言葉の欄: あり（画面内のスクリプトで固定の文字列と照合している）\n状態コードとタイトルだけ記録（本文は保存しない）",
      "社内向けなら Deployment Protection の Vercel Authentication を「All Deployments」にする", key="vercel-app-open|example-status-board.vercel.app")
    a("web", "info", "認証なしで開く .vercel.app の本番URL", "example-lp.vercel.app",
      "タイトル:「Example サービス紹介」\n保護設定: カスタムドメイン以外を保護\n状態コードとタイトルだけ記録（本文は保存しない）", key="vercel-app-open|example-lp.vercel.app")
    a("dns", "high", "行き先のサービスに未接続のサブドメイン（GitHub Pages）", "docs.example.com",
      "CNAME先: example-inc.github.io\nHTTP 404・行き先のサービスが「その名前のサイトは無い」と答えている（本文は保存しない）",
      "使っていないなら DNS レコードを消す。放置すると、第三者が行き先のサービスで同じ名前を登録し、自分のドメイン名義のページを出せる", key="dangling|docs.example.com")
    a("dns", "medium", "DMARC が無い（なりすましメールを受信側が止められない）", "example.com", "_dmarc のTXTレコードが無い",
      "_dmarc に v=DMARC1; p=none; rua=mailto:… を入れてレポートを確かめ、p=quarantine → p=reject に上げる", key="dmarc|example.com")
    a("dns", "info", "メール認証とCAAの状態", "example.com",
      "MX: あり\nSPF: あり（~all）\nDMARC: なし\nDKIM: セレクタ google\nCAA: なし（どの認証局でも証明書を発行できる）", key="mail-auth|example.com")
    a("aws", "critical", "ルートユーザーにMFAがない", "prod (000000000000)", "", "ルートでログインしMFAを登録")
    a("aws", "high", "インターネット全体に開いた管理/DBポート", "prod (000000000000) / ap-northeast-1 / sg-0example", "22(SSH)",
      "送信元を絞るか SSM Session Manager に切り替える")
    a("supabase", "critical", "Security Advisor: RLS Disabled in Public", "shop-demo / public.orders",
      "Table public.orders is public, but RLS has not been enabled.", "テーブルの RLS を有効にし、必要な行だけ読めるポリシーを書く")
    a("gcp", "critical", "誰でも読めるCloud Storageバケット", "example-prod / gs://example-uploads", "roles/storage.objectViewer",
      "allUsers を外し、公開アクセス防止を有効に")
    a("azure", "high", "インターネット全体に開いた管理/DBポート", "Example Sub / nsg-web / allow-rdp", "3389(RDP)",
      "送信元を絞るか、Azure Bastion に切り替える")
    a("cloudflare", "medium", "SSL/TLS が Flexible（Cloudflare→サーバー間が暗号化されない）", "example.com", "", "Full (strict) に")
    a("gmail", "high", "全メールの自動転送がオン", "you@example.com", "転送先: unknown@example.net", "覚えがなければ即オフにしてパスワード変更")
    a("gmail", "info", "このアカウントから送信できる別アドレス（Send As）", "you@example.com", "info@example.com", "")
    for m, item in [("mac", "FileVault"), ("mac", "Gatekeeper"), ("github", "example-inc Dependabot"), ("aws", "prod (000000000000)"),
                    ("gmail", "you@example.com")]:
        r.cov(m, item, "ok")
    r.cov("gmail", "Workspace管理 (example.com)", "skip", "Admin APIはドメイン全体の委任が必要")
    r.cov("mac", "LAN側の待ち受け（自分以外のプロセス）", "ok", "自分のアドレス1件 × 22ポートに接続を試した")
    r.cov("web", "Vercel example-inc 本番URL（.vercel.app）", "ok", "12件: 認証なしで開く 2 / 保護あり 8 / 別の場所へ転送 1 / デプロイなし 0")
    r.cov("web", "Vercel example-inc 本番URL 未確認: Vercel の自動アクセス対策に当たった（回避しない）", "skip", "1件: example-app.vercel.app",
          blocks=[("", "=example-app.vercel.app")])
    r.cov("dns", "old.example.com", "skip", "DNSにはあるが HTTP で応答が無い（未接続かどうか確認できない）", blocks=[("サブドメイン", "=old.example.com")])
    return r


def previous() -> list[dict]:
    """前回分の見本。NEW_KEYS 以外は前回もあった扱いにし、1件を「解消」に見せる。"""
    cur = [f.to_dict() for f in result().findings if f.key not in NEW_KEYS]
    cur.append({"module": "web", "severity": "high", "title": "SSL証明書の期限が近い", "target": "old.example.com",
                "detail": "", "fix": "", "key": "demo-resolved"})
    return cur
