import { describe, expect, it } from "vitest";

const EXPECTED = [
  "audit_code",
  "check_package",
  "check_prompt",
  "check_command",
  "check_domain",
  "scan_site",
  "check_mcp_server",
  "check_data_leak",
];

describe("live SLF Guardian hosted MCP", () => {
  it("lists all eight tools without an API key", async () => {
    const response = await fetch("https://mcp.slfguardian.com/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(response.status).toBe(200);
    const text = await response.text();
    let data: { result?: { tools?: Array<{ name: string }> } };
    try {
      data = JSON.parse(text) as typeof data;
    } catch {
      const line = text.split("\n").find((item) => item.startsWith("data:"));
      if (!line) throw new Error("No JSON or SSE data line in the MCP response");
      data = JSON.parse(line.slice(5).trim()) as typeof data;
    }
    const names = (data.result?.tools ?? []).map((tool) => tool.name).sort();
    expect(names).toEqual([...EXPECTED].sort());
  }, 30_000);
});
