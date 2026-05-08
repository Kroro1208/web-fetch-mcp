# fetch-mcp-server

Claude Code のビルトイン `WebFetch` ツールは、ほぼすべてのページを **Haiku で要約してから** メインモデルに渡します。
このサーバーはその要約レイヤーを完全にバイパスし、生の Markdown コンテンツを直接返します。

> 参考: [あなたのClaude CodeのWebFetch、実はWebをちゃんと読んでいない](https://zenn.dev/zhizhiarv/articles/claude-code-webfetch-haiku-summary)

## ツール一覧

| ツール名 | 用途 |
|---|---|
| `fetch_article` | Readability で本文抽出 → Markdown。ブログ・記事に最適 |
| `fetch_full` | ページ全体を HTML→Markdown 変換（本文抽出なし） |
| `fetch_markdown_url` | GitHub raw / AWS docs など Markdown 直取得。URL 自動変換付き |

各ツールは `max_chars` と `offset` を受け取ります。レスポンスに `next_offset` がある場合は、同じ URL と `offset: next_offset` で続きのチャンクを取得できます。

デフォルトでは localhost / private IP への取得を拒否します。信頼できるローカルURLを読む場合だけ `allow_private_network: true` を指定してください。

### URL 自動変換（`fetch_markdown_url`）

- `github.com/.../blob/...` → `raw.githubusercontent.com` に変換
- `docs.aws.amazon.com/.../*.html` → `*.md` に変換（AWS docs の Markdown エンドポイント対応）

## インストール

```bash
git clone <this-repo>
cd fetch-mcp-server
pnpm install
pnpm run build
```

## Claude Code への登録

`~/.claude.json` または プロジェクトの `.claude/settings.json` に追加:

```json
{
  "mcpServers": {
    "fetch": {
      "command": "node",
      "args": ["/path/to/fetch-mcp-server/dist/index.js"]
    }
  }
}
```

## CLAUDE.md への追記（推奨）

```markdown
## Web コンテンツ取得のルール

URLを取得・読む場合は必ず fetch MCP ツールを使うこと。
ビルトインの WebFetch は **使用禁止**（Haiku 要約レイヤーを経由するため情報が失われる）。

用途別:
- 記事・ブログ・ドキュメント → `fetch_article`
- APIリファレンス全体・全文が必要 → `fetch_full`
- GitHub raw / AWS docs → `fetch_markdown_url`
- GitHub PR/Issue/コード → `gh` CLI を使う
```

## セキュリティ上の注意

ビルトイン WebFetch は Haiku を第一フィルタとして **Prompt Injection 対策**を兼ねています。
このサーバーはそのフィルタをバイパスするため、悪意あるページの Prompt Injection が
直接メインモデルに届くリスクがあります。

ツール出力では本文を `<untrusted_web_content>` で囲みますが、これは安全境界を明示するための補助です。
信頼できる URL にのみ使用してください。

## ローカル開発

```bash
# TypeScript ウォッチモード
pnpm run dev

# MCP Inspector でテスト
npx @modelcontextprotocol/inspector node dist/index.js
```
