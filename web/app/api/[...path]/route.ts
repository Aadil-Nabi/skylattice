// Runtime reverse-proxy: forwards /api/* to the Go backend (BACKEND_URL). Reading
// the env at request time keeps dev (localhost) and the container (backend)
// working from the same build, and keeps all crypto server-side.
import { NextRequest } from "next/server";

function backend(): string {
  return process.env.BACKEND_URL || "http://localhost:8080";
}

async function proxy(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const { path } = await ctx.params;
  const target = `${backend()}/${path.join("/")}${req.nextUrl.search}`;

  const method = req.method;
  const hasBody = method !== "GET" && method !== "HEAD";

  let res: Response;
  try {
    res = await fetch(target, {
      method,
      headers: { "Content-Type": req.headers.get("content-type") || "application/json" },
      body: hasBody ? await req.text() : undefined,
      cache: "no-store",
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
