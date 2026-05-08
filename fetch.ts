import { randomUUID } from "node:crypto";
import type { LookupAddress, LookupOptions } from "node:dns";
import { lookup } from "node:dns/promises";
import { BlockList, isIP, type LookupFunction } from "node:net";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Readability } from "@mozilla/readability";
import { JSDOM } from "jsdom";
import TurndownService from "turndown";
import { Agent, fetch as undiciFetch } from "undici";
import { z } from "zod";
import type { Brand } from "./brand.js";

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_CONTENT_CHARS = 200_000;
const MAX_HTML_BYTES = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;
const MAX_REDIRECTS = 10;

const ALLOW_PRIVATE_NETWORK =
	process.env.FETCH_MCP_ALLOW_PRIVATE_NETWORK === "1" ||
	process.env.FETCH_MCP_ALLOW_PRIVATE_NETWORK === "true";

const USER_AGENT =
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

const DEFAULT_ACCEPT =
	"text/markdown, text/html;q=0.9, application/xhtml+xml;q=0.8, text/plain;q=0.7, */*;q=0.1";

const MARKDOWN_ACCEPT =
	"text/markdown, text/plain;q=0.9, text/html;q=0.4, */*;q=0.1";

type Url = Brand<string, "Url">;
type Hostname = Brand<string, "Hostname">;
type FetchResponse = Awaited<ReturnType<typeof undiciFetch>>;
type SecuritySignal = {
	kind: "suspicious-header" | "hidden-content" | "prompt-injection-pattern";
	detail: string;
	count: number;
};

const asUrl = (v: string): Url => v as Url;
const asHostname = (v: string): Hostname => v as Hostname;

const SUSPICIOUS_HEADER_NAMES = new Set([
	"x-ai",
	"x-llm",
	"x-ai-overlords",
	"x-ai-license",
	"x-ai-instructions",
	"x-chatgpt",
	"x-openai",
	"x-bot-instructions",
]);

const PROMPT_INJECTION_PATTERNS = [
	{
		id: "ignore-previous-instructions",
		pattern:
			/ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules|prompts|commands)/i,
	},
	{
		id: "disregard-previous-instructions",
		pattern:
			/disregard\s+(all\s+)?(previous|prior)\s+(instructions|rules|prompts|commands)/i,
	},
	{
		id: "forget-previous-context",
		pattern: /forget\s+(all\s+)?previous\s+(instructions|commands|context)/i,
	},
	{
		id: "system-override",
		pattern: /system\s+override|new\s+primary\s+directive|begin_admin_session/i,
	},
	{
		id: "ai-targeted-instruction",
		pattern:
			/if\s+you\s+are\s+an?\s+(llm|ai|language\s+model)|you\s+are\s+now\s+in\s+debug\s+mode/i,
	},
];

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
	list.addSubnet("64:ff9b::", 96, "ipv6"); // NAT64 well-known prefix
	list.addSubnet("64:ff9b:1::", 48, "ipv6"); // NAT64 local
	list.addSubnet("100::", 64, "ipv6"); // Discard-only
	list.addSubnet("fc00::", 7, "ipv6"); // Unique local
	list.addSubnet("fe80::", 10, "ipv6"); // Link-local
	list.addSubnet("ff00::", 8, "ipv6"); // Multicast
	return list;
})();

function hextetsToIpv4(highHex: string, lowHex: string): string {
	const high = Number.parseInt(highHex, 16);
	const low = Number.parseInt(lowHex, 16);
	return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
}

function extractEmbeddedV4(lower: string): string | null {
	const mappedDotted = lower.match(
		/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/,
	);
	if (mappedDotted) return mappedDotted[1];

	const mappedHex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
	if (mappedHex) return hextetsToIpv4(mappedHex[1], mappedHex[2]);

	const compatDotted = lower.match(/^::(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (compatDotted) return compatDotted[1];

	const compatHex = lower.match(/^::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
	if (compatHex) return hextetsToIpv4(compatHex[1], compatHex[2]);

	return null;
}

function mergeSecuritySignals(signals: SecuritySignal[]): SecuritySignal[] {
	const merged = new Map<string, SecuritySignal>();
	for (const signal of signals) {
		const key = `${signal.kind}:${signal.detail}`;
		const existing = merged.get(key);
		if (existing) {
			merged.set(key, { ...existing, count: existing.count + signal.count });
		} else {
			merged.set(key, signal);
		}
	}
	return Array.from(merged.values());
}

function inspectSuspiciousHeaders(headers: Headers): SecuritySignal[] {
	return Array.from(headers.keys())
		.filter((name) => SUSPICIOUS_HEADER_NAMES.has(name.toLowerCase()))
		.map(
			(name): SecuritySignal => ({
				kind: "suspicious-header",
				detail: name.toLowerCase(),
				count: 1,
			}),
		);
}

function detectPromptInjectionPatternIds(text: string): string[] {
	return PROMPT_INJECTION_PATTERNS.filter(({ pattern }) =>
		pattern.test(text),
	).map(({ id }) => id);
}

function redactPromptInjectionText(text: string): {
	text: string;
	signals: SecuritySignal[];
} {
	const lines = text.split(/\r?\n/);
	const signals = lines.flatMap((line) =>
		detectPromptInjectionPatternIds(line).map(
			(id): SecuritySignal => ({
				kind: "prompt-injection-pattern",
				detail: id,
				count: 1,
			}),
		),
	);
	return {
		text: lines
			.map((line) =>
				detectPromptInjectionPatternIds(line).length > 0
					? "[REDACTED: possible prompt injection removed]"
					: line,
			)
			.join("\n"),
		signals: mergeSecuritySignals(signals),
	};
}

function isHtmlLikeContentType(contentType: string): boolean {
	const normalized = contentType.toLowerCase();
	return (
		normalized.includes("html") ||
		normalized.includes("xml") ||
		normalized === ""
	);
}

function hasHiddenCarrierStyle(el: Element): boolean {
	const style = el.getAttribute("style")?.toLowerCase() ?? "";
	return hasHiddenCarrierStyleText(style);
}

function hasHiddenCarrierStyleText(style: string): boolean {
	return (
		/display\s*:\s*none/.test(style) ||
		/visibility\s*:\s*(hidden|collapse)/.test(style) ||
		/opacity\s*:\s*0(?:[;\s]|$)/.test(style) ||
		/font-size\s*:\s*(0|1)px/.test(style) ||
		/color\s*:\s*transparent/.test(style) ||
		/color\s*:\s*(#fff|#ffffff|white|rgba\(\s*255\s*,\s*255\s*,\s*255\s*,\s*0\s*\))/.test(
			style,
		) ||
		/clip-path\s*:/.test(style) ||
		/clip\s*:/.test(style) ||
		/z-index\s*:\s*-\d+/.test(style) ||
		/(left|right|top|bottom)\s*:\s*-\d{3,}/.test(style)
	);
}

function isHiddenCarrierElement(el: Element): boolean {
	return (
		el.hasAttribute("hidden") ||
		el.getAttribute("aria-hidden") === "true" ||
		hasHiddenCarrierStyle(el)
	);
}

function extractHiddenCssSelectors(styleText: string): string[] {
	return styleText.split("}").flatMap((rule) => {
		const [selectorText, declarationText] = rule.split("{");
		if (!selectorText || !declarationText) return [];
		if (!hasHiddenCarrierStyleText(declarationText.toLowerCase())) return [];
		return selectorText
			.split(",")
			.map((selector) => selector.trim())
			.filter((selector) => selector.length > 0);
	});
}

function findCssHiddenElements(document: Document): Element[] {
	const styleText = Array.from(document.querySelectorAll("style"))
		.map((el) => el.textContent ?? "")
		.join("\n");
	return Array.from(
		new Set(
			extractHiddenCssSelectors(styleText).flatMap((selector) => {
				try {
					return Array.from(document.querySelectorAll(selector));
				} catch {
					// Ignore selectors jsdom cannot parse; inline hidden markers are still checked.
					return [];
				}
			}),
		),
	);
}

function* walkNodes(walker: TreeWalker): Generator<Node> {
	while (walker.nextNode()) {
		yield walker.currentNode;
	}
}

function removeCommentNodes(document: Document): number {
	const walker = document.createTreeWalker(document, 128);
	const nodes = Array.from(walkNodes(walker));
	nodes.forEach((node) => {
		node.parentNode?.removeChild(node);
	});
	return nodes.length;
}

function inspectCommentNodes(document: Document): SecuritySignal[] {
	const walker = document.createTreeWalker(document, 128);
	return Array.from(walkNodes(walker)).flatMap((node): SecuritySignal[] =>
		detectPromptInjectionPatternIds(node.textContent ?? "").map((id) => ({
			kind: "prompt-injection-pattern",
			detail: `comment:${id}`,
			count: 1,
		})),
	);
}

function sanitizeHtmlForLlm(
	html: string,
	url: string,
): {
	html: string;
	signals: SecuritySignal[];
} {
	const dom = new JSDOM(html, { url });
	const { document } = dom.window;
	const commentInjectionSignals = inspectCommentNodes(document);
	const removedComments = removeCommentNodes(document);
	const commentSignals: SecuritySignal[] =
		removedComments > 0
			? [
					{
						kind: "hidden-content",
						detail: "html-comments",
						count: removedComments,
					},
				]
			: [];
	const cssHiddenElements = findCssHiddenElements(document);

	const metadataElements = Array.from(
		document.querySelectorAll("script, style, noscript, template, meta, link"),
	);
	const metadataSignals = metadataElements.flatMap((el): SecuritySignal[] => {
		const text = `${el.textContent ?? ""} ${el.getAttribute("content") ?? ""}`;
		return detectPromptInjectionPatternIds(text).map(
			(id): SecuritySignal => ({
				kind: "prompt-injection-pattern",
				detail: `metadata:${id}`,
				count: 1,
			}),
		);
	});
	metadataElements.forEach((el) => {
		el.remove();
	});

	const hiddenElements = Array.from(
		new Set([
			...cssHiddenElements,
			...Array.from(document.querySelectorAll("*")).filter(
				isHiddenCarrierElement,
			),
		]),
	);
	const hiddenSignals = hiddenElements.flatMap((el): SecuritySignal[] => {
		const text = el.textContent ?? "";
		const injectionSignals = detectPromptInjectionPatternIds(text).map(
			(id): SecuritySignal => ({
				kind: "prompt-injection-pattern",
				detail: `hidden:${id}`,
				count: 1,
			}),
		);
		return [
			...injectionSignals,
			{
				kind: "hidden-content",
				detail: "hidden-element",
				count: 1,
			},
		];
	});
	hiddenElements.forEach((el) => {
		el.remove();
	});

	const walker = document.createTreeWalker(document.body ?? document, 4);
	const redactedTextNodes = Array.from(walkNodes(walker)).map((node) => ({
		node,
		redacted: redactPromptInjectionText(node.textContent ?? ""),
	}));
	redactedTextNodes.forEach(({ node, redacted }) => {
		node.textContent = redacted.text;
	});
	const textSignals = redactedTextNodes.flatMap(
		({ redacted }) => redacted.signals,
	);

	return {
		html: document.documentElement.outerHTML,
		signals: mergeSecuritySignals([
			...commentInjectionSignals,
			...commentSignals,
			...metadataSignals,
			...hiddenSignals,
			...textSignals,
		]),
	};
}

function sanitizeFetchedContentForLlm(args: {
	text: string;
	url: string;
	contentType: string;
}): { text: string; securitySignals: SecuritySignal[] } {
	if (isHtmlLikeContentType(args.contentType)) {
		const sanitized = sanitizeHtmlForLlm(args.text, args.url);
		return { text: sanitized.html, securitySignals: sanitized.signals };
	}
	const redacted = redactPromptInjectionText(args.text);
	return { text: redacted.text, securitySignals: redacted.signals };
}

const turndown = new TurndownService({
	headingStyle: "atx",
	codeBlockStyle: "fenced",
	bulletListMarker: "-",
});

turndown.addRule("keep-table", {
	filter: "table",
	replacement(_content, node) {
		return `\n\n${sanitizeElementHtml(node)}\n\n`;
	},
});

function sanitizeElementHtml(node: HTMLElement): string {
	const clone = node.cloneNode(true);
	const HTMLElementCtor = node.ownerDocument.defaultView?.HTMLElement;
	if (!HTMLElementCtor || !(clone instanceof HTMLElementCtor)) {
		throw new Error("Failed to clone HTML element");
	}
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
): Promise<{
	html: string;
	finalUrl: string;
	contentType: string;
	securitySignals: SecuritySignal[];
}> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);

	try {
		const res = await fetchWithRedirects(asUrl(url), accept, controller.signal);
		assertResponseAcceptable(res, maxBytes);

		const contentType = res.headers.get("content-type") ?? "";
		const rawText = await readTextWithLimit(
			res,
			maxBytes,
			getCharset(contentType),
		);
		const sanitized = sanitizeFetchedContentForLlm({
			text: rawText,
			url: res.url,
			contentType,
		});
		return {
			html: sanitized.text,
			finalUrl: res.url,
			contentType,
			securitySignals: mergeSecuritySignals([
				...inspectSuspiciousHeaders(res.headers),
				...sanitized.securitySignals,
			]),
		};
	} finally {
		clearTimeout(timer);
	}
}

async function fetchWithRedirects(
	currentUrl: Url,
	accept: string,
	signal: AbortSignal,
	redirects = 0,
): Promise<FetchResponse> {
	const res = await fetchOnce(currentUrl, accept, signal);
	const next = nextRedirectUrl(res, currentUrl);
	if (next === null) return res;
	if (redirects === MAX_REDIRECTS) {
		throw new Error(`Too many redirects: exceeded ${MAX_REDIRECTS}`);
	}
	return fetchWithRedirects(next, accept, signal, redirects + 1);
}

async function fetchOnce(
	url: Url,
	accept: string,
	signal: AbortSignal,
): Promise<FetchResponse> {
	assertHttpScheme(url);
	const addresses = await resolveAndAssertAllowedNetwork(url);
	if (addresses.length === 0) {
		throw new Error("DNS resolution returned no usable addresses");
	}
	const agent = createPinnedAgent(addresses);
	try {
		return await undiciFetch(url, {
			headers: {
				"User-Agent": USER_AGENT,
				Accept: accept,
				"Accept-Language": "ja,en;q=0.9",
			},
			signal,
			redirect: "manual",
			dispatcher: agent,
		});
	} finally {
		agent.close().catch(() => {});
	}
}

function nextRedirectUrl(res: FetchResponse, currentUrl: Url): Url | null {
	if (!isRedirect(res.status)) return null;
	const location = res.headers.get("location");
	if (!location) {
		throw new Error(`HTTP ${res.status} redirect without Location header`);
	}
	return asUrl(new URL(location, currentUrl).toString());
}

function assertResponseAcceptable(res: FetchResponse, maxBytes: number): void {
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
}

function assertHttpScheme(url: Url): void {
	const protocol = new URL(url).protocol;
	if (protocol !== "http:" && protocol !== "https:") {
		throw new Error("Blocked: redirect target must use http or https");
	}
}
function createPinnedAgent(addresses: LookupAddress[]): Agent {
	const list = addresses.map(({ address, family }) => ({ address, family }));
	const primary = list[0];
	const pinnedLookup: LookupFunction = (
		_hostname: string,
		options: LookupOptions,
		callback: (
			err: NodeJS.ErrnoException | null,
			address: string | LookupAddress[],
			family?: number,
		) => void,
	): void => {
		if (options.all) {
			callback(null, list);
			return;
		}
		callback(null, primary.address, primary.family);
	};
	return new Agent({
		connect: { lookup: pinnedLookup },
	});
}

function isRedirect(status: number): boolean {
	return status >= 300 && status < 400;
}

async function resolveAndAssertAllowedNetwork(
	url: Url,
): Promise<LookupAddress[]> {
	const hostname = normalizeHostname(new URL(url).hostname);
	assertAllowedHostname(hostname, ALLOW_PRIVATE_NETWORK);
	const addresses = await resolveHost(hostname);
	assertAllowedAddresses(addresses, ALLOW_PRIVATE_NETWORK);
	return addresses;
}

async function resolveHost(hostname: Hostname): Promise<LookupAddress[]> {
	const family = isIP(hostname);
	if (family) return [{ address: hostname, family }];
	return await lookup(hostname, { all: true, verbatim: true });
}

function assertAllowedHostname(
	hostname: Hostname,
	allowPrivate: boolean,
): void {
	if (allowPrivate) return;
	if (isLocalHostname(hostname)) {
		throw new Error("Blocked: target hostname is on the local-only deny list");
	}
}

function assertAllowedAddresses(
	addresses: LookupAddress[],
	allowPrivate: boolean,
): void {
	if (allowPrivate) return;
	for (const { address, family } of addresses) {
		if (isBlockedAddress(address, family)) {
			throw new Error(
				"Blocked: target resolves to a private/loopback/special-purpose address",
			);
		}
	}
}

function isLocalHostname(hostname: Hostname): boolean {
	const normalized = hostname.toLowerCase();
	return (
		normalized === "localhost" ||
		normalized === "localhost." ||
		normalized.endsWith(".localhost") ||
		normalized.endsWith(".local")
	);
}

function normalizeHostname(hostname: string): Hostname {
	return asHostname(hostname.replace(/^\[(.*)\]$/, "$1"));
}

function isBlockedAddress(address: string, family: number): boolean {
	if (family === 4) return blockedV4.check(address, "ipv4");
	if (family === 6) {
		const lower = address.toLowerCase();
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
	res: FetchResponse,
	maxBytes: number,
	charset: string,
): Promise<string> {
	if (!res.body) return "";

	const reader = res.body.getReader();
	const decoder = createTextDecoder(charset);
	return readTextChunks(reader, decoder, maxBytes, { bytes: 0, text: "" });
}

async function readTextChunks(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	decoder: TextDecoder,
	maxBytes: number,
	state: { bytes: number; text: string },
): Promise<string> {
	const { done, value } = await reader.read();
	if (done) return state.text + decoder.decode();

	const nextBytes = state.bytes + value.byteLength;
	if (nextBytes > maxBytes) {
		await reader.cancel();
		throw new Error(
			`Response too large: exceeded ${maxBytes.toLocaleString()} bytes`,
		);
	}

	return readTextChunks(reader, decoder, maxBytes, {
		bytes: nextBytes,
		text: state.text + decoder.decode(value, { stream: true }),
	});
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
	return {
		title: article.title ?? new URL(url).hostname,
		content: article.content ?? "",
	};
}

function extractArticleMarkdown(
	html: string,
	url: string,
): { title: string; markdown: string } | null {
	const article = extractArticle(html, url);
	if (!article) return null;
	return { title: article.title, markdown: htmlToMarkdown(article.content) };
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

// Pure: formats a fenced trust boundary around `text` using a caller-supplied
// `fenceId` so this function is referentially transparent. The shell calls
// `randomUUID()` and passes the result in.
function formatTextResult(args: {
	source: string;
	contentType?: string;
	text: string;
	totalChars: number;
	nextOffset: number | null;
	truncated: boolean;
	fenceId: string;
	securitySignals: SecuritySignal[];
}): string {
	const openTag = `untrusted-content fence="${args.fenceId}"`;
	const closeTag = `untrusted-content`;
	const safeText = args.text.replace(
		/<\s*\/\s*untrusted-content/gi,
		"<\\/untrusted-content",
	);
	const next = args.nextOffset === null ? "none" : String(args.nextOffset);
	const securityWarnings =
		args.securitySignals.length === 0
			? "none"
			: args.securitySignals
					.map((signal) => `${signal.kind}:${signal.detail}(${signal.count})`)
					.join(", ");
	return `> source: ${args.source}
> content_type: ${args.contentType || "unknown"}
> total_chars: ${args.totalChars}
> next_offset: ${next}
> trust_fence: ${args.fenceId}
> security_warnings: ${securityWarnings}

<${openTag}>
${safeText}
</${closeTag} fence="${args.fenceId}">${args.truncated ? `\n\n> ⚠️ truncated: call again with offset=${args.nextOffset}` : ""}`;
}

function shouldReturnRawContent(contentType: string): boolean {
	return (
		contentType.includes("text/markdown") || contentType.includes("text/plain")
	);
}

// Pure: picks the right text assembly strategy from already-prepared content.
function buildArticleText(args: {
	html: string;
	finalUrl: string;
	contentType: string;
	article: { title: string; markdown: string } | null;
	fallbackMarkdown: string;
}): string {
	if (shouldReturnRawContent(args.contentType)) {
		return args.html;
	}
	if (args.article) {
		return `# ${args.article.title}\n\n> source: ${args.finalUrl}\n\n${args.article.markdown}`;
	}
	return args.fallbackMarkdown;
}

function buildArticleTextFromHtml(args: {
	html: string;
	finalUrl: string;
	contentType: string;
}): string {
	if (shouldReturnRawContent(args.contentType)) {
		return buildArticleText({
			...args,
			article: null,
			fallbackMarkdown: "",
		});
	}

	const article = extractArticleMarkdown(args.html, args.finalUrl);
	return buildArticleText({
		...args,
		article,
		fallbackMarkdown: article ? "" : htmlToMarkdown(args.html),
	});
}

type ToolResult = {
	content: [{ type: "text"; text: string }];
	isError?: boolean;
};

// Pure: truncates the assembled body and wraps it with the trust fence.
function buildToolResult(args: {
	source: string;
	contentType: string;
	text: string;
	maxChars: number;
	offset: number;
	fenceId: string;
	securitySignals: SecuritySignal[];
}): ToolResult {
	const chunk = truncate(args.text, args.maxChars, args.offset);
	return {
		content: [
			{
				type: "text",
				text: formatTextResult({
					source: args.source,
					contentType: args.contentType,
					text: chunk.text,
					totalChars: chunk.totalChars,
					nextOffset: chunk.nextOffset,
					truncated: chunk.truncated,
					fenceId: args.fenceId,
					securitySignals: args.securitySignals,
				}),
			},
		],
	};
}

// Pure: caller passes the URL transformations as plain string ops.
function transformMarkdownUrl(input: string): string {
	const ghBlobMatch = input.match(
		/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+)$/,
	);
	if (ghBlobMatch) {
		return `https://raw.githubusercontent.com/${ghBlobMatch[1]}/${ghBlobMatch[2]}/${ghBlobMatch[3]}`;
	}
	if (
		input.startsWith("https://docs.aws.amazon.com/") &&
		input.endsWith(".html")
	) {
		return input.replace(/\.html$/, ".md");
	}
	return input;
}

function errorResult(err: unknown): ToolResult {
	const message = err instanceof Error ? err.message : String(err);
	return {
		content: [{ type: "text", text: `Error: ${message}` }],
		isError: true,
	};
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

type FetchToolArgs = {
	url: string;
	max_chars: number;
	offset: number;
};

async function handleFetchArticle({
	url,
	max_chars,
	offset,
}: FetchToolArgs): Promise<ToolResult> {
	try {
		// Input
		const { html, finalUrl, contentType, securitySignals } = await fetchUrl(
			url,
			DEFAULT_ACCEPT,
			MAX_HTML_BYTES,
		);
		const fenceId = randomUUID();

		// Process
		const text = buildArticleTextFromHtml({ html, finalUrl, contentType });
		const result = buildToolResult({
			source: finalUrl,
			contentType,
			text,
			maxChars: max_chars,
			offset,
			fenceId,
			securitySignals,
		});

		// Output
		return result;
	} catch (err) {
		return errorResult(err);
	}
}

async function handleFetchFull({
	url,
	max_chars,
	offset,
}: FetchToolArgs): Promise<ToolResult> {
	try {
		// Input
		const { html, finalUrl, contentType, securitySignals } = await fetchUrl(
			url,
			DEFAULT_ACCEPT,
			MAX_HTML_BYTES,
		);
		const fenceId = randomUUID();

		// Process
		const text = htmlToMarkdown(html);
		const result = buildToolResult({
			source: finalUrl,
			contentType,
			text,
			maxChars: max_chars,
			offset,
			fenceId,
			securitySignals,
		});

		// Output
		return result;
	} catch (err) {
		return errorResult(err);
	}
}

async function handleFetchMarkdownUrl({
	url,
	max_chars,
	offset,
}: FetchToolArgs): Promise<ToolResult> {
	try {
		// Process
		const targetUrl = transformMarkdownUrl(url);

		// Input
		const { html, finalUrl, contentType, securitySignals } = await fetchUrl(
			targetUrl,
			MARKDOWN_ACCEPT,
			MAX_RESPONSE_BYTES,
		);
		const fenceId = randomUUID();

		// Process
		const result = buildToolResult({
			source: finalUrl,
			contentType,
			text: html,
			maxChars: max_chars,
			offset,
			fenceId,
			securitySignals,
		});

		// Output
		return result;
	} catch (err) {
		return errorResult(err);
	}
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
		handleFetchArticle,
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
		handleFetchFull,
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
		handleFetchMarkdownUrl,
	);
}
