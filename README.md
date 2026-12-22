# @slfguardian/openai-agents

SLF Guardian MCP tools for the OpenAI Agents SDK (JavaScript/TypeScript). Main project: [slf-guardian-mcp](https://github.com/slfguardian/slf-guardian-mcp).

The package exposes the same eight pre-action checks as the [hosted SLF Guardian MCP server](https://mcp.slfguardian.com/mcp) as OpenAI Agents SDK tools: `check_package`, `check_command`, `check_prompt`, `check_domain`, `audit_code`, `scan_site`, `check_mcp_server` and `check_data_leak`. Each tool returns the API JSON unchanged; HTTP errors are returned as `{ ok: false, error, status, help }` and are never turned into a pass or thrown from tool execution. The wrapper never decides a verdict itself.

## Install

```sh
npm install @slfguardian/openai-agents @openai/agents zod
```

Set `SLF_API_KEY` in the agent process (the older name `SLF_GUARDIAN_API_KEY` is also read). A free key includes 500 checks per month and can be created without signup:

```sh
curl -X POST https://slfguardian.com/v1/keys \
  -H 'Content-Type: application/json' \
  -d '{}'
```

For payment-per-call, pass an x402-enabled `paymentFetch` instead of an API key. Key selection order is `options.apiKey`, `SLF_API_KEY`, `SLF_GUARDIAN_API_KEY`, `paymentFetch`, then one lazily-created free key cached by the process. No key at all works too: the client creates the free no-signup key on first use. The hosted MCP server at `https://mcp.slfguardian.com/mcp` also answers keyless with a limit of 50 calls per IP per day.

## Agent example

```ts
import { Agent, run } from "@openai/agents";
import { slfGuardianTools } from "@slfguardian/openai-agents";

const agent = new Agent({
  name: "Guardian agent",
  instructions:
    "Before installing a package, opening a link or running a command, call the matching SLF Guardian tool and follow its verdict.",
  tools: Object.values(slfGuardianTools()),
});

const result = await run(agent, "Check the npm package left-pad before I install it.");
console.log(result.finalOutput);
```

The model needs `OPENAI_API_KEY`; the tools use `SLF_API_KEY` unless configured with a different option.

## Tools and prices

| Tool | API check | Price per call |
| --- | --- | ---: |
| `check_package` | npm or PyPI package safety | $0.005 |
| `check_domain` | domain trust and DNS | $0.01 |
| `check_command` | shell or SQL command risk | $0.01 |
| `check_prompt` | prompt-injection indicators | $0.01 |
| `audit_code` | static source audit | $0.05 |
| `scan_site` | passive website scan | $0.02 |
| `check_mcp_server` | MCP server manifest check | $0.01 |
| `check_data_leak` | data leak check before sending | $0.01 |

Prices are x402 pay-per-call prices in USDC on Base for successful paid calls. Free API keys include 500 checks per month; monthly card plans via Polar are Starter ($9/month, 2,000 checks — [subscribe](https://buy.polar.sh/polar_cl_HrAM4nYxKI1GIO4cCxioS6yPQVaPfHAQ2UNGB4P5xaC)) and Team ($19/month, 10,000 checks — [subscribe](https://buy.polar.sh/polar_cl_nvGicOsZUjkHvuWJ5ZRe5IHUa8XXsosIMmpL713ZAEc)), or extra checks at 0.01 USD each prepaid. One key can be used with the Security API, MCP server and [Package Guard](https://slfguardian.com/package-guard). Each product has its own monthly quota of checks. See [API plans and limits](https://slfguardian.com/api).

## Individual tools

```ts
import { checkPackage, SlfGuardianClient } from "@slfguardian/openai-agents";

const tools = [checkPackage({ apiKey: process.env.SLF_API_KEY })];
const client = new SlfGuardianClient();
const result = await client.checkMcpServer({ url: "https://example.com/mcp" });
```

Each tool also has a standalone factory: `checkDomain`, `checkCommand`, `checkPrompt`, `auditCode`, `scanSite`, `checkMcpServer` and `checkDataLeak`.

## Related packages

- Python: [`slf-guardian-openai-agents`](https://pypi.org/project/slf-guardian-openai-agents/) ([GitHub](https://github.com/slfguardian/slf-guardian-openai-agents))
- LlamaIndex: [`llama-index-tools-slfguardian`](https://pypi.org/project/llama-index-tools-slfguardian/)
- LangChain: [`langchain-slfguardian`](https://pypi.org/project/langchain-slfguardian/)
- Vercel AI SDK: [`@slfguardian/ai-sdk`](https://www.npmjs.com/package/@slfguardian/ai-sdk)

Public benchmark: 307 malicious + 598 benign packages, 85.7% recall at 0.33% false positives; 47/47 malicious MCP manifests at 1.82% false positives on 110 public servers / 1,284 tools: [package-guard-benchmark](https://github.com/slfguardian/package-guard-benchmark).
