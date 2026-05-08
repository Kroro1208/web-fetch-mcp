import { randomUUID } from "node:crypto";
import type { LookupAddress } from "node:dns";
import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Readability } from "@mozilla/readability";
import { JSDOM } from "jsdom";
import TurndownService from "turndown";
import { Agent, fetch as undiciFetch } from "undici";
import { z } from "zod";

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_CONTENT_CHARS = 200_000;
const MAX_HTML_BYTES = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;
const MAX_REDIRECTS = 10;

// Operator-only override. Hidden from the LLM-visible tool surface so an
// attacker who controls a fetched page cannot prompt-inject the model into
// flipping the SSRF guard. Set FETCH_MCP_ALLOW_PRIVATE_NETWORK=1 to permit
// private/loopback targets (e.g. for local dev).
const ALLOW_PRIVATE_NETWORK =
	process.env.FETCH_MCP_ALLOW_PRIVATE_NETWORK === "1" ||
	process.env.FETCH_MCP_ALLOW_PRIVATE_NETWORK === "true";

const USER_AGENT =
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

const DEFAULT_ACCEPT =
	"text/markdown, text/html;q=0.9, application/xhtml+xml;q=0.8, text/plain;q=0.7, */*;q=0.1";

const MARKDOWN_ACCEPT =
	"text/markdown, text/plain;q=0.9, text/html;q=0.4, */*;q=0.1";

const urlSchema = z
	.string()
	.url()
	.refine(
		(value) => {
			const protocol = new URL(value).protocol;
			return protocol === "http:" || protocol === "https:";
		},
		{ message: "URL must use http or https" },
	)
	.describe("取得するURL");

// Block private, loopback, link-local, multicast, and special-purpose ranges.
// IPv4 and IPv6 are kept in separate BlockList instances on purpose: a single
// BlockList that carries `::ffff:0:0/96` will mistakenly match every IPv4
// address because Node internally normalizes IPv4 to its v4-mapped form
// before subnet comparison.
const blockedV4 = (() => {
	const list = new BlockList();
	// RFC 1918 + RFC 6890 / IANA Special-Purpose
	list.addSubnet("0.0.0.0", 8, "ipv4");
	list.addSubnet("10.0.0.0", 8, "ipv4");
	list.addSubnet("100.64.0.0", 10, "ipv4"); // Carrier-grade NAT
	list.addSubnet("127.0.0.0", 8, "ipv4");
	list.addSubnet("169.254.0.0", 16, "ipv4"); // Link-local + cloud metadata
	list.addSubnet("172.16.0.0", 12, "ipv4");
	list.addSubnet("192.0.0.0", 24, "ipv4");
	list.addSubnet("192.0.2.0", 24, "ipv4"); // TEST-NET-1
	list.addSubnet("192.168.0.0", 16, "ipv4");
	list.addSubnet("198.18.0.0", 15, "ipv4"); // Benchmarking
	list.addSubnet("198.51.100.0", 24, "ipv4"); // TEST-NET-2
	list.addSubnet("203.0.113.0", 24, "ipv4"); // TEST-NET-3
	list.addSubnet("224.0.0.0", 4, "ipv4"); // Multicast
	list.addSubnet("240.0.0.0", 4, "ipv4"); // Reserved (incl. 255.255.255.255)
	return list;
})();

const blockedV6 = (() => {
	const list = new BlockList();
	list.addAddress("::", "ipv6"); // Unspecified
	list.addAddress("::1", "ipv6"); // Loopback
	// IPv4-mapped (`::ffff:0:0/96`) and IPv4-compatible (`::/96`) are matched
	// by extractEmbeddedV4 + isBlockedAddress, not by this list, to avoid the
	// IPv4-side cross-contamination described above.
	list.addSubnet("64:ff9b::", 96, "ipv6"); // NAT64 well-known prefix
	list.addSubnet("64:ff9b:1::", 48, "ipv6"); // NAT64 local
	list.addSubnet("100::", 64, "ipv6"); // Discard-only
	list.addSubnet("fc00::", 7, "ipv6"); // Unique local
	list.addSubnet("fe80::", 10, "ipv6"); // Link-local
	list.addSubnet("ff00::", 8, "ipv6"); // Multicast
	return list;
})();

// Returns the embedded IPv4 dotted-decimal for v4-mapped (`::ffff:...`) or
// v4-compatible (`::...`) IPv6 forms — covering both dotted and hex hextet
// serializations the WHATWG URL parser may produce.
function extractEmbeddedV4(lower: string): string | null {
	let m = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (m) return m[1];
	m = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
	if (m) {
		const high = Number.parseInt(m[1], 16);
		const low = Number.parseInt(m[2], 16);
		return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
	}
	m = lower.match(/^::(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (m) return m[1];
	m = lower.match(/^::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
	if (m) {
		const high = Number.parseInt(m[1], 16);
		const low = Number.parseInt(m[2], 16);
		return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
	}
	return null;
}

const turndown = new TurndownService({
	headingStyle: "atx",
	codeBlockStyle: "fenced",
	bulletListMarker: "-",
});

// Preserve table structure but strip executable / dangerous content first.
// Without this, the previous implementation emitted `node.outerHTML` verbatim,
// letting <script>, <iframe>, srcdoc, on*-handlers, and javascript:/data: URLs
// survive into the returned Markdown.
turndown.addRule("keep-table", {
	filter: "table",
	replacement(_content, node) {
		return `\n\n${sanitizeElementHtml(node as Element)}\n\n`;
	},
});

function sanitizeElementHtml(node: Element): string {
	const clone = node.cloneNode(true) as Element;
	const blocklist =
		"script, style, iframe, object, embed, link, meta, form, input, button, textarea, select, base, frame, frameset";
	for (const el of Array.from(clone.querySelectorAll(blocklist))) {
		el.remove();
	}
	const all = [clone, ...Array.from(clone.querySelectorAll("*"))];
	for (const el of all) {
		for (const attr of Array.from(el.attributes)) {
			const name = attr.name.toLowerCase();
			const value = attr.value.trim().toLowerCase();
			const isUrlAttr =
				name === "href" ||
				name === "src" ||
				name === "action" ||
				name === "formaction" ||
				name === "background" ||
				name === "poster" ||
				name === "data" ||
				name === "ping";
			if (name.startsWith("on")) {
				el.removeAttribute(attr.name);
			} else if (name === "srcdoc" || name === "style") {
				el.removeAttribute(attr.name);
			} else if (
				isUrlAttr &&
				(value.startsWith("javascript:") ||
					value.startsWith("vbscript:") ||
					value.startsWith("data:"))
			) {
				el.removeAttribute(attr.name);
			}
		}
	}
	return clone.outerHTML;
}

async function fetchUrl(
	url: string,
	accept = DEFAULT_ACCEPT,
	maxBytes = MAX_RESPONSE_BYTES,
): Promise<{ html: string; finalUrl: string; contentType: string }> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);

	try {
		let currentUrl = url;
		let res: Awaited<ReturnType<typeof undiciFetch>> | null = null;

		for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
			// Defense-in-depth: re-check the protocol on every iteration. Zod only
			// guards the user-supplied entry URL; redirects could otherwise smuggle
			// data:/file:/etc. and bypass the SSRF resolver entirely.
			const parsed = new URL(currentUrl);
			if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
				throw new Error("Blocked: redirect target must use http or https");
			}

			// Validate AND pin the address. The lookup result is reused as the
			// connector's lookup callback so the actual TCP connection cannot
			// resolve to a different IP than the one we just approved (defends
			// against DNS rebinding TOCTOU between this validator and undici).
			const addresses = await resolveAndAssertAllowedNetwork(currentUrl);
			if (addresses.length === 0) {
				throw new Error("DNS resolution returned no usable addresses");
			}
			const agent = createPinnedAgent(addresses);

			try {
				res = await undiciFetch(currentUrl, {
					headers: {
						"User-Agent": USER_AGENT,
						Accept: accept,
						"Accept-Language": "ja,en;q=0.9",
					},
					signal: controller.signal,
					redirect: "manual",
					dispatcher: agent,
				});
			} finally {
				agent.close().catch(() => {});
			}

			if (!isRedirect(res.status)) break;

			const location = res.headers.get("location");
			if (!location) {
				throw new Error(`HTTP ${res.status} redirect without Location header`);
			}

			currentUrl = new URL(location, currentUrl).toString();
			if (redirects === MAX_REDIRECTS) {
				throw new Error(`Too many redirects: exceeded ${MAX_REDIRECTS}`);
			}
		}

		if (!res) {
			throw new Error("Fetch failed before receiving a response");
		}

		if (!res.ok) {
			throw new Error(`HTTP ${res.status} ${res.statusText}`);
		}

		const contentType = res.headers.get("content-type") ?? "";
		if (!isTextContentType(contentType)) {
			throw new Error(`Unsupported content-type: ${contentType || "unknown"}`);
		}

		const contentLength = res.headers.get("content-length");
		if (contentLength && Number(contentLength) > maxBytes) {
			throw new Error(
				`Response too large: ${Number(contentLength).toLocaleString()} bytes (limit: ${maxBytes.toLocaleString()} bytes)`,
			);
		}

		const html = await readTextWithLimit(
			res,
			maxBytes,
			getCharset(contentType),
		);
		return { html, finalUrl: res.url, contentType };
	} finally {
		clearTimeout(timer);
	}
}

function createPinnedAgent(addresses: LookupAddress[]): Agent {
	const list = addresses.map(({ address, family }) => ({ address, family }));
	const primary = list[0];
	return new Agent({
		connect: {
			lookup: (_hostname, options, callback) => {
				if ((options as { all?: boolean })?.all) {
					(callback as (err: Error | null, addresses: LookupAddress[]) => void)(
						null,
						list,
					);
					return;
				}
				(
					callback as (
						err: Error | null,
						address: string,
						family: number,
					) => void
				)(null, primary.address, primary.family);
			},
		},
	});
}

function isRedirect(status: number): boolean {
	return status >= 300 && status < 400;
}

async function resolveAndAssertAllowedNetwork(
	url: string,
): Promise<LookupAddress[]> {
	const hostname = normalizeHostname(new URL(url).hostname);

	if (ALLOW_PRIVATE_NETWORK) {
		const family = isIP(hostname);
		if (family) return [{ address: hostname, family }];
		return await lookup(hostname, { all: true, verbatim: true });
	}

	if (isLocalHostname(hostname)) {
		// Generic message: do not echo the hostname back to the caller; that
		// just confirms private DNS records to whoever drives the tool.
		throw new Error("Blocked: target hostname is on the local-only deny list");
	}

	const family = isIP(hostname);
	const addresses: LookupAddress[] = family
		? [{ address: hostname, family }]
		: await lookup(hostname, { all: true, verbatim: true });

	for (const { address, family: f } of addresses) {
		if (isBlockedAddress(address, f)) {
			throw new Error(
				"Blocked: target resolves to a private/loopback/special-purpose address",
			);
		}
	}

	return addresses;
}

function isLocalHostname(hostname: string): boolean {
	const normalized = hostname.toLowerCase();
	return (
		normalized === "localhost" ||
		normalized === "localhost." ||
		normalized.endsWith(".localhost") ||
		normalized.endsWith(".local")
	);
}

function normalizeHostname(hostname: string): string {
	return hostname.replace(/^\[(.*)\]$/, "$1");
}

function isBlockedAddress(address: string, family: number): boolean {
	if (family === 4) return blockedV4.check(address, "ipv4");
	if (family === 6) {
		const lower = address.toLowerCase();
		// Block any IPv4 embedded in v4-mapped or v4-compatible form regardless of
		// serialization; OS routability of these forms is unpredictable so we
		// treat them as private wholesale.
		if (extractEmbeddedV4(lower) !== null) return true;
		return blockedV6.check(address, "ipv6");
	}
	return true;
}

function isTextContentType(contentType: string): boolean {
	const normalized = contentType.toLowerCase();
	return (
		normalized === "" ||
		normalized.startsWith("text/") ||
		normalized.includes("json") ||
		normalized.includes("xml") ||
		normalized.includes("markdown") ||
		normalized.includes("xhtml")
	);
}

async function readTextWithLimit(
	res: Awaited<ReturnType<typeof undiciFetch>>,
	maxBytes: number,
	charset: string,
): Promise<string> {
	if (!res.body) return "";

	const reader = res.body.getReader();
	const decoder = createTextDecoder(charset);
	let bytes = 0;
	let text = "";

	while (true) {
		const { done, value } = await reader.read();
		if (done) break;
		bytes += value.byteLength;
		if (bytes > maxBytes) {
			await reader.cancel();
			throw new Error(
				`Response too large: exceeded ${maxBytes.toLocaleString()} bytes`,
			);
		}
		text += decoder.decode(value, { stream: true });
	}

	text += decoder.decode();
	return text;
}

function getCharset(contentType: string): string {
	const match = contentType.match(/charset\s*=\s*"?([^";\s]+)"?/i);
	return match?.[1] ?? "utf-8";
}

function createTextDecoder(charset: string): TextDecoder {
	try {
		return new TextDecoder(charset);
	} catch {
		return new TextDecoder("utf-8");
	}
}

function extractArticle(
	html: string,
	url: string,
): { title: string; content: string } | null {
	const dom = new JSDOM(html, { url });
	const reader = new Readability(dom.window.document);
	const article = reader.parse();
	if (!article) return null;
	return { title: article.title, content: article.content };
}

function htmlToMarkdown(html: string): string {
	return turndown.turndown(html);
}

function truncate(
	text: string,
	maxChars: number,
	offset: number,
): {
	text: string;
	truncated: boolean;
	totalChars: number;
	nextOffset: number | null;
} {
	const totalChars = text.length;
	const safeOffset = Math.min(offset, totalChars);
	const nextOffset =
		safeOffset + maxChars < totalChars ? safeOffset + maxChars : null;
	const chunk = text.slice(safeOffset, safeOffset + maxChars);

	if (!nextOffset) {
		return { text: chunk, truncated: false, totalChars, nextOffset: null };
	}

	return {
		text:
			chunk +
			`\n\n---\n⚠️ コンテンツが ${maxChars.toLocaleString()} 文字で切り捨てられました（全体: ${text.length.toLocaleString()} 文字）`,
		truncated: true,
		totalChars,
		nextOffset,
	};
}

function formatTextResult(args: {
	source: string;
	contentType?: string;
	text: string;
	totalChars: number;
	nextOffset: number | null;
	truncated: boolean;
}): string {
	// Per-call random fence id. Even if the upstream body contains the literal
	// string `</untrusted-content>`, the model can verify the closing tag's
	// UUID against the metadata header. The replace below is belt-and-braces.
	const fenceId = randomUUID();
	const openTag = `untrusted-content fence="${fenceId}"`;
	const closeTag = `untrusted-content`;
	const safeText = args.text.replace(
		/<\s*\/\s*untrusted-content/gi,
		"<\\/untrusted-content",
	);
	const next = args.nextOffset === null ? "none" : String(args.nextOffset);
	return `> source: ${args.source}
> content_type: ${args.contentType || "unknown"}
> total_chars: ${args.totalChars}
> next_offset: ${next}
> trust_fence: ${fenceId}

<${openTag}>
${safeText}
</${closeTag} fence="${fenceId}">${args.truncated ? `\n\n> ⚠️ truncated: call again with offset=${args.nextOffset}` : ""}`;
}

function inputSchema(description: string) {
	return z.object({
		url: urlSchema.describe(description),
		max_chars: z
			.number()
			.int()
			.min(1000)
			.max(500_000)
			.default(MAX_CONTENT_CHARS)
			.describe("返却する最大文字数"),
		offset: z
			.number()
			.int()
			.min(0)
			.default(0)
			.describe("返却開始位置。next_offsetが返った場合に続き取得へ使う"),
	});
}

export function registerFetchTools(server: McpServer): void {
	// ── Tool 1: fetch_article ────────────────────────────────────────────────
	server.registerTool(
		"fetch_article",
		{
			title: "Fetch Article (Readability)",
			description: `URLからWebページを取得し、Readabilityで本文を抽出してMarkdownで返す。
広告・ナビゲーション・サイドバーを除去した記事本文のみを返す。
ブログ記事・ドキュメント・ニュース記事などに最適。

Claude CodeのビルトインWebFetchと違い、Haikuによる要約を一切行わず生のコンテンツを返す。

Args:
  - url (string): 取得するURL（http/https）
  - max_chars (number): 返却する最大文字数（デフォルト: 200000）
  - offset (number): 続き取得の開始位置

Returns:
  Markdown形式の本文テキスト。先頭にタイトルと元URLを付加。
  Readabilityで本文抽出できない場合はfetch_fullにフォールバック。

Examples:
  - 使う場面: "この記事を読んで" → fetch_article
  - 使う場面: ドキュメント・技術ブログを参照しながら実装
  - 使わない場面: PDFやバイナリファイル（エラーになる）`,
			inputSchema: inputSchema("取得するURL"),
			annotations: {
				readOnlyHint: true,
				destructiveHint: false,
				idempotentHint: true,
				openWorldHint: true,
			},
		},
		async ({ url, max_chars, offset }) => {
			try {
				const { html, finalUrl, contentType } = await fetchUrl(
					url,
					DEFAULT_ACCEPT,
					MAX_HTML_BYTES,
				);

				// Markdownレスポンスはそのまま返す
				if (
					contentType.includes("text/markdown") ||
					contentType.includes("text/plain")
				) {
					const chunk = truncate(html, max_chars, offset);
					return {
						content: [
							{
								type: "text",
								text: formatTextResult({
									source: finalUrl,
									contentType,
									text: chunk.text,
									totalChars: chunk.totalChars,
									nextOffset: chunk.nextOffset,
									truncated: chunk.truncated,
								}),
							},
						],
					};
				}

				const article = extractArticle(html, finalUrl);
				if (article) {
					const md = htmlToMarkdown(article.content);
					const full = `# ${article.title}\n\n> source: ${finalUrl}\n\n${md}`;
					const chunk = truncate(full, max_chars, offset);
					return {
						content: [
							{
								type: "text",
								text: formatTextResult({
									source: finalUrl,
									contentType,
									text: chunk.text,
									totalChars: chunk.totalChars,
									nextOffset: chunk.nextOffset,
									truncated: chunk.truncated,
								}),
							},
						],
					};
				}

				// Readabilityで取れない場合はフルHTMLをMarkdownに変換
				const md = htmlToMarkdown(html);
				const chunk = truncate(md, max_chars, offset);
				return {
					content: [
						{
							type: "text",
							text: formatTextResult({
								source: finalUrl,
								contentType,
								text: chunk.text,
								totalChars: chunk.totalChars,
								nextOffset: chunk.nextOffset,
								truncated: chunk.truncated,
							}),
						},
					],
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					content: [{ type: "text", text: `Error: ${message}` }],
					isError: true,
				};
			}
		},
	);

	// ── Tool 2: fetch_full ───────────────────────────────────────────────────
	server.registerTool(
		"fetch_full",
		{
			title: "Fetch Full Page (No Extraction)",
			description: `URLからWebページ全体をHTMLからMarkdownに変換して返す。
本文抽出を行わず、ページ全体の構造（ナビゲーション含む）をそのまま変換する。
ドキュメントサイトのサイドバーやAPIリファレンス全体を取得したいときに使う。

Claude CodeのビルトインWebFetchと違い、Haikuによる要約を一切行わない。

Args:
  - url (string): 取得するURL
  - max_chars (number): 返却する最大文字数（デフォルト: 200000）
  - offset (number): 続き取得の開始位置

Returns:
  ページ全体のMarkdown変換テキスト

Examples:
  - 使う場面: APIリファレンスの全項目を確認したい
  - 使う場面: fetch_articleで内容が不十分だった
  - fetch_articleとの違い: こちらはナビゲーション等も含む全文`,
			inputSchema: inputSchema("取得するURL"),
			annotations: {
				readOnlyHint: true,
				destructiveHint: false,
				idempotentHint: true,
				openWorldHint: true,
			},
		},
		async ({ url, max_chars, offset }) => {
			try {
				const { html, finalUrl, contentType } = await fetchUrl(
					url,
					DEFAULT_ACCEPT,
					MAX_HTML_BYTES,
				);
				const md = htmlToMarkdown(html);
				const chunk = truncate(md, max_chars, offset);
				return {
					content: [
						{
							type: "text",
							text: formatTextResult({
								source: finalUrl,
								contentType,
								text: chunk.text,
								totalChars: chunk.totalChars,
								nextOffset: chunk.nextOffset,
								truncated: chunk.truncated,
							}),
						},
					],
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					content: [{ type: "text", text: `Error: ${message}` }],
					isError: true,
				};
			}
		},
	);

	// ── Tool 3: fetch_markdown_url ───────────────────────────────────────────
	server.registerTool(
		"fetch_markdown_url",
		{
			title: "Fetch Markdown from URL",
			description: `Markdownを直接返すURLを取得する専用ツール。
GitHub raw URL・AWS docs（.htmlを.mdに変換）・Zenn/Qiita API等に使う。

URLの自動変換も行う:
  - github.com/.../blob/... → raw.githubusercontent.com に変換
  - docs.aws.amazon.com/.../*.html → *.md に変換（AWS docs Markdown対応）

Args:
  - url (string): MarkdownコンテンツのURL
  - max_chars (number): 返却する最大文字数（デフォルト: 200000）
  - offset (number): 続き取得の開始位置

Returns:
  Markdownテキストそのまま

Examples:
  - 使う場面: GitHub上のREADME.mdやソースコードを読む
  - 使う場面: AWS docsを正確に読む（.htmlを.mdに自動変換）`,
			inputSchema: inputSchema("MarkdownコンテンツのURL"),
			annotations: {
				readOnlyHint: true,
				destructiveHint: false,
				idempotentHint: true,
				openWorldHint: true,
			},
		},
		async ({ url, max_chars, offset }) => {
			try {
				// URL自動変換
				let targetUrl = url;

				// GitHub blob URL → raw URL
				const ghBlobMatch = url.match(
					/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+)$/,
				);
				if (ghBlobMatch) {
					targetUrl = `https://raw.githubusercontent.com/${ghBlobMatch[1]}/${ghBlobMatch[2]}/${ghBlobMatch[3]}`;
				}

				// AWS docs .html → .md
				if (
					url.startsWith("https://docs.aws.amazon.com/") &&
					url.endsWith(".html")
				) {
					targetUrl = url.replace(/\.html$/, ".md");
				}

				const {
					html: body,
					finalUrl,
					contentType,
				} = await fetchUrl(targetUrl, MARKDOWN_ACCEPT, MAX_RESPONSE_BYTES);
				const chunk = truncate(body, max_chars, offset);

				return {
					content: [
						{
							type: "text",
							text: formatTextResult({
								source: finalUrl,
								contentType,
								text: chunk.text,
								totalChars: chunk.totalChars,
								nextOffset: chunk.nextOffset,
								truncated: chunk.truncated,
							}),
						},
					],
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					content: [{ type: "text", text: `Error: ${message}` }],
					isError: true,
				};
			}
		},
	);
}
