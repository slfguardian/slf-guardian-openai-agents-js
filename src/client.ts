export type SlfGuardianOptions = {
  apiKey?: string;
  baseUrl?: string;
  paymentFetch?: typeof fetch;
};

export type SlfGuardianError = {
  ok: false;
  error: string;
  status: number;
  help: string;
};

export type SlfGuardianResponse = Record<string, unknown> | SlfGuardianError;

type JsonObject = Record<string, unknown>;

const DEFAULT_BASE_URL = "https://slfguardian.com";
const FREE_KEY_HELP =
  "The free API key includes 500 checks per month. If it is exhausted, see https://slfguardian.com/api for top-up options, or create a new no-signup key with POST https://slfguardian.com/v1/keys and an empty JSON body.";
const keyPromises = new Map<string, Promise<string>>();

function environmentApiKey(): string | undefined {
  const processLike = (globalThis as typeof globalThis & {
    process?: { env?: Record<string, string | undefined> };
  }).process;
  const env = processLike?.env ?? {};
  const value = env.SLF_API_KEY?.trim() || env.SLF_GUARDIAN_API_KEY?.trim() || undefined;
  return value;
}

function baseUrl(value?: string): string {
  return (value || DEFAULT_BASE_URL).replace(/\/+$/, "");
}

function errorHelp(status: number): string {
  if (status === 401) {
    return `The API key was not accepted. Check SLF_API_KEY (or SLF_GUARDIAN_API_KEY) or create a free key with POST https://slfguardian.com/v1/keys. ${FREE_KEY_HELP}`;
  }
  if (status === 402) {
    return FREE_KEY_HELP;
  }
  if (status === 429) {
    return "The API rate limit was reached. Retry after a short delay. " + FREE_KEY_HELP;
  }
  if (status >= 500 || status === 0) {
    return "The SLF Guardian API is temporarily unavailable. Retry later. " + FREE_KEY_HELP;
  }
  return `The request was not accepted (HTTP ${status}). Check the tool input and API documentation. ${FREE_KEY_HELP}`;
}

function errorMessage(value: unknown, status: number): string {
  if (typeof value === "string" && value) return value;
  if (value && typeof value === "object") {
    const body = value as JsonObject;
    for (const field of ["error", "message", "detail"]) {
      if (typeof body[field] === "string" && body[field]) return body[field] as string;
    }
  }
  return `SLF Guardian API request failed with HTTP ${status}.`;
}

function asError(value: unknown, status: number): SlfGuardianError {
  return {
    ok: false,
    error: errorMessage(value, status),
    status,
    help: errorHelp(status),
  };
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

async function createFreeKey(url: string): Promise<string> {
  const response = await fetch(`${url}/v1/keys`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  const body = await readJson(response);
  if (!response.ok) {
    throw Object.assign(new Error(errorMessage(body, response.status)), { status: response.status });
  }
  const key = body && typeof body === "object" ? (body as JsonObject).api_key : undefined;
  if (typeof key !== "string" || !key) {
    throw Object.assign(new Error("The API did not return an api_key."), { status: response.status });
  }
  return key;
}

function cachedFreeKey(url: string): Promise<string> {
  let promise = keyPromises.get(url);
  if (!promise) {
    promise = createFreeKey(url);
    keyPromises.set(url, promise);
  }
  return promise;
}

export class SlfGuardianClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly paymentFetch?: typeof fetch;

  constructor(options: SlfGuardianOptions = {}) {
    this.baseUrl = baseUrl(options.baseUrl);
    this.apiKey = options.apiKey?.trim() || undefined;
    this.paymentFetch = options.paymentFetch;
  }

  async post(path: string, body: JsonObject): Promise<SlfGuardianResponse> {
    let apiKey = this.apiKey || environmentApiKey();
    const usePaymentFetch = !apiKey && Boolean(this.paymentFetch);
    if (!apiKey && !usePaymentFetch) {
      try {
        apiKey = await cachedFreeKey(this.baseUrl);
      } catch (error) {
        const status =
          error && typeof error === "object" && "status" in error && typeof error.status === "number"
            ? error.status
            : 0;
        return asError(error instanceof Error ? error.message : error, status);
      }
    }

    const headers: Record<string, string> = { "content-type": "application/json" };
    if (apiKey) headers.authorization = `Bearer ${apiKey}`;
    try {
      const fetcher = usePaymentFetch ? this.paymentFetch! : fetch;
      const response = await fetcher(`${this.baseUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      const result = await readJson(response);
      if (!response.ok) return asError(result, response.status);
      if (!result || typeof result !== "object" || Array.isArray(result)) {
        return asError("The API returned an invalid JSON response.", response.status);
      }
      return result as JsonObject;
    } catch (error) {
      return asError(error instanceof Error ? error.message : error, 0);
    }
  }

  checkPackage(input: { ecosystem: "npm" | "pypi"; name: string; version?: string }) {
    return this.post("/v1/package", input);
  }

  checkDomain(input: { domain: string }) {
    return this.post("/v1/domain", input);
  }

  checkCommand(input: { command: string; kind?: "shell" | "sql" | "auto" }) {
    return this.post("/v1/command", input);
  }

  checkPrompt(input: { text?: string; html?: string; url?: string }) {
    return this.post("/v1/prompt", input);
  }

  auditCode(input: {
    code?: string;
    path?: string;
    files?: Array<{ path: string; content: string }>;
  }) {
    return this.post("/v1/audit", input);
  }

  scanSite(input: { domain: string }) {
    return this.post("/v1/scan", input);
  }

  checkMcpServer(input: {
    url?: string;
    manifest?: Record<string, unknown>;
    previousFingerprint?: string;
    headers?: Record<string, string>;
  }) {
    return this.post("/v1/mcp", input);
  }

  checkDataLeak(input: { text?: string; data?: unknown; destination?: string; kind?: string }) {
    return this.post("/v1/leak", input);
  }
}
