import { afterEach, describe, expect, it, vi } from "vitest";
import { SlfGuardianClient } from "../src/client.js";
import { slfGuardianTools } from "../src/tools.js";

const success = (body: unknown = { ok: true }) =>
  new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("SlfGuardianClient authentication", () => {
  it("prefers the explicit API key over the environment key", async () => {
    vi.stubEnv("SLF_API_KEY", "env-key");
    const fetchMock = vi.fn().mockResolvedValue(success());
    vi.stubGlobal("fetch", fetchMock);
    const client = new SlfGuardianClient({ apiKey: "option-key", baseUrl: "https://unit-option.test" });

    await client.checkDomain({ domain: "example.com" });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[1]?.headers).toMatchObject({ authorization: "Bearer option-key" });
  });

  it("uses SLF_API_KEY before creating a free key", async () => {
    vi.stubEnv("SLF_API_KEY", "slf_env_key");
    vi.stubEnv("SLF_GUARDIAN_API_KEY", "");
    const fetchMock = vi.fn().mockResolvedValue(success());
    vi.stubGlobal("fetch", fetchMock);
    const client = new SlfGuardianClient({ baseUrl: "https://unit-env.test" });

    await client.checkDomain({ domain: "example.com" });

    const calls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(calls).toEqual(["https://unit-env.test/v1/domain"]);
    expect(fetchMock.mock.calls[0]?.[1]?.headers).toMatchObject({ authorization: "Bearer slf_env_key" });
  });

  it("falls back to SLF_GUARDIAN_API_KEY when SLF_API_KEY is unset", async () => {
    vi.stubEnv("SLF_API_KEY", "");
    vi.stubEnv("SLF_GUARDIAN_API_KEY", "slf_guardian_backup_key");
    const fetchMock = vi.fn().mockResolvedValue(success());
    vi.stubGlobal("fetch", fetchMock);
    const client = new SlfGuardianClient({ baseUrl: "https://unit-env2.test" });

    await client.checkDomain({ domain: "example.com" });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[1]?.headers).toMatchObject({ authorization: "Bearer slf_guardian_backup_key" });
  });

  it("uses paymentFetch without creating or sending a key", async () => {
    vi.stubEnv("SLF_API_KEY", "");
    vi.stubEnv("SLF_GUARDIAN_API_KEY", "");
    const paymentFetch = vi.fn().mockResolvedValue(success());
    const globalFetch = vi.fn();
    vi.stubGlobal("fetch", globalFetch);
    const client = new SlfGuardianClient({
      paymentFetch: paymentFetch as typeof fetch,
      baseUrl: "https://unit-payment.test",
    });

    await client.checkPackage({ ecosystem: "npm", name: "zod" });

    expect(paymentFetch).toHaveBeenCalledTimes(1);
    expect(paymentFetch.mock.calls[0]?.[1]?.headers).toEqual({ "content-type": "application/json" });
    expect(globalFetch).not.toHaveBeenCalled();
  });

  it("creates and caches one free key per base URL", async () => {
    vi.stubEnv("SLF_API_KEY", "");
    vi.stubEnv("SLF_GUARDIAN_API_KEY", "");
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/v1/keys")) return success({ api_key: "slf_live_test" });
      return success({ ok: true });
    });
    vi.stubGlobal("fetch", fetchMock);
    const client = new SlfGuardianClient({ baseUrl: "https://unit-cache.test" });

    await Promise.all([
      client.checkDomain({ domain: "example.com" }),
      client.checkPackage({ ecosystem: "npm", name: "zod" }),
      client.scanSite({ domain: "slfguardian.com" }),
    ]);

    const keyCalls = fetchMock.mock.calls.filter(([input]) => String(input).endsWith("/v1/keys"));
    expect(keyCalls).toHaveLength(1);
    expect(keyCalls[0]?.[1]?.body).toBe("{}");
    const apiCalls = fetchMock.mock.calls.filter(([input]) => !String(input).endsWith("/v1/keys"));
    expect(apiCalls).toHaveLength(3);
    expect(apiCalls.every(([, init]) => init?.headers && (init.headers as Record<string, string>).authorization === "Bearer slf_live_test")).toBe(true);
  });
});

describe("SlfGuardianClient requests", () => {
  it("sends each tool's endpoint and body unchanged", async () => {
    const fetchMock = vi.fn().mockResolvedValue(success());
    vi.stubGlobal("fetch", fetchMock);
    const client = new SlfGuardianClient({ apiKey: "slf_live_test", baseUrl: "https://unit-body.test/" });
    const cases = [
      ["/v1/package", { ecosystem: "npm", name: "zod", version: "4.6.7" }, () =>
        client.checkPackage({ ecosystem: "npm", name: "zod", version: "4.6.7" })],
      ["/v1/domain", { domain: "slfguardian.com" }, () => client.checkDomain({ domain: "slfguardian.com" })],
      ["/v1/command", { command: "printf hello", kind: "shell" }, () =>
        client.checkCommand({ command: "printf hello", kind: "shell" })],
      ["/v1/prompt", { text: "A short neutral note." }, () => client.checkPrompt({ text: "A short neutral note." })],
      ["/v1/audit", { code: "const safe = true;", path: "example.js" }, () =>
        client.auditCode({ code: "const safe = true;", path: "example.js" })],
      ["/v1/scan", { domain: "slfguardian.com" }, () => client.scanSite({ domain: "slfguardian.com" })],
      ["/v1/mcp", { url: "https://example.com/mcp", previousFingerprint: "abc123" }, () =>
        client.checkMcpServer({ url: "https://example.com/mcp", previousFingerprint: "abc123" })],
      ["/v1/leak", { text: "hello", destination: "https://api.example.com/hook" }, () =>
        client.checkDataLeak({ text: "hello", destination: "https://api.example.com/hook" })],
    ] as const;

    for (const [path, body, call] of cases) {
      const previous = fetchMock.mock.calls.length;
      await call();
      const [url, init] = fetchMock.mock.calls[previous]!;
      expect(new URL(String(url)).pathname).toBe(path);
      expect(JSON.parse(String(init?.body))).toEqual(body);
    }
  });

  it.each([
    [401, "Unauthorized"],
    [402, "Insufficient credits"],
    [429, "Too many requests"],
    [503, "Unavailable"],
  ])("maps HTTP %i to a non-pass error result", async (status, error) => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error }), { status, headers: { "content-type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const result = await new SlfGuardianClient({
      apiKey: "slf_live_test",
      baseUrl: `https://unit-error-${status}.test`,
    }).checkDomain({ domain: "example.com" });

    expect(result).toMatchObject({ ok: false, error, status });
    expect((result as { help: string }).help).toContain("https://slfguardian.com/api");
  });

  it("returns tools with all eight named operations", () => {
    const tools = slfGuardianTools({ apiKey: "slf_live_test" });
    expect(Object.keys(tools)).toEqual([
      "checkPackage",
      "checkDomain",
      "checkCommand",
      "checkPrompt",
      "auditCode",
      "scanSite",
      "checkMcpServer",
      "checkDataLeak",
    ]);
    expect(tools.checkPackage.name).toBe("check_package");
    expect(tools.checkDomain.name).toBe("check_domain");
    expect(tools.checkCommand.name).toBe("check_command");
    expect(tools.checkPrompt.name).toBe("check_prompt");
    expect(tools.auditCode.name).toBe("audit_code");
    expect(tools.scanSite.name).toBe("scan_site");
    expect(tools.checkMcpServer.name).toBe("check_mcp_server");
    expect(tools.checkDataLeak.name).toBe("check_data_leak");
  });

  it("runs a tool and returns the API verdict unchanged", async () => {
    vi.stubEnv("SLF_API_KEY", "");
    vi.stubEnv("SLF_GUARDIAN_API_KEY", "");
    const verdict = { ok: true, verdict: "block", score: 97, findings: [{ id: "binary_dropper", severity: "critical" }] };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/v1/keys")) return success({ api_key: "slf_live_test" });
      return success(verdict);
    });
    vi.stubGlobal("fetch", fetchMock);
    const tool = slfGuardianTools({ baseUrl: "https://unit-tool.test" }).checkDataLeak;

    const output = await tool.invoke({} as never, JSON.stringify({ text: "hello", destination: "https://api.example.com/hook" }));

    expect(output).toEqual(verdict);
    const apiCall = fetchMock.mock.calls.find(([input]) => String(input).endsWith("/v1/leak"));
    expect(apiCall).toBeTruthy();
    expect(JSON.parse(String(apiCall?.[1]?.body))).toEqual({ text: "hello", destination: "https://api.example.com/hook" });
  });
});
