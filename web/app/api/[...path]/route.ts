// Runtime reverse-proxy: forwards /api/* to the Go backend (BACKEND_URL). Reading
// the env at request time keeps dev (localhost) and the container (backend)
// working from the same build, and keeps all crypto server-side.
//
// When BACKEND_URL is https, we fetch through an undici Agent configured for
// mutual TLS: it trusts the backend via BACKEND_CA_FILE and presents the web
// client cert (BACKEND_CLIENT_CERT_FILE / _KEY_FILE). We use undici's own fetch
// so the dispatcher class matches (Node's global fetch rejects a foreign one).
import { NextRequest } from "next/server";
import { readFileSync } from "node:fs";
import { Agent, fetch as undiciFetch } from "undici";

function backend(): string {
  return process.env.BACKEND_URL || "http://localhost:8080";
}

let agent: Agent | undefined;
let agentReady = false;

// Lazily build the mTLS dispatcher once, from the cert files. Only for https.
function dispatcher(): Agent | undefined {
  if (!backend().startsWith("https")) return undefined;
  if (agentReady) return agent;
  agentReady = true;
  const caFile = process.env.BACKEND_CA_FILE;
  const certFile = process.env.BACKEND_CLIENT_CERT_FILE;
  const keyFile = process.env.BACKEND_CLIENT_KEY_FILE;
  agent = new Agent({
    connect: {
      ca: caFile ? readFileSync(caFile) : undefined,
      cert: certFile ? readFileSync(certFile) : undefined,
      key: keyFile ? readFileSync(keyFile) : undefined,
    },
  });
  return agent;
}

async function proxy(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const { path } = await ctx.params;
  const target = `${backend()}/${path.join("/")}${req.nextUrl.search}`;

  const method = req.method;
  const hasBody = method !== "GET" && method !== "HEAD";

  let res: Awaited<ReturnType<typeof undiciFetch>>;
  try {
    res = await undiciFetch(target, {
      method,
      headers: { "Content-Type": req.headers.get("content-type") || "application/json" },
      body: hasBody ? await req.text() : undefined,
      dispatcher: dispatcher(),
    });
  } catch (err) {
    return Response.json(
      { error: `proxy: cannot reach backend at ${backend()}: ${(err as Error).message}` },
      { status: 502 },
    );
  }

  if (res.status === 204) return new Response(null, { status: 204 });

  const body = await res.text();
  return new Response(body, {
    status: res.status,
    headers: { "Content-Type": res.headers.get("content-type") || "application/json" },
  });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const DELETE = proxy;
export const PATCH = proxy;
