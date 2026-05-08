#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { registerFetchTools } from "./fetch.js";

const server = new McpServer({
	name: "fetch-mcp-server",
	version: "1.0.0",
});

registerFetchTools(server);

async function main(): Promise<void> {
	const transport = new StdioServerTransport();
	await server.connect(transport);
	// stdioモードではconsole.errorのみ使用（stdoutはMCPプロトコル用）
	console.error("fetch-mcp-server running on stdio");
}

main().catch((err) => {
	console.error("Fatal error:", err);
	process.exit(1);
});
