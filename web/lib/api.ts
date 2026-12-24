// Thin client over the LatticeDroid backend, reached through the Next proxy at
// /api (see app/api/[...path]/route.ts). The browser never calls the Go API or
// CRDP directly.
import type {
  CryptoBOM,
  Customer,
  CustomerInput,
  Payment,
  PaymentInput,
  RawCustomer,
} from "./types";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    cache: "no-store",
  });
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.error) msg = body.error;
    } catch {
      /* non-JSON error */
    }
    throw new Error(msg);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  ready: () => req<{ status: string }>("/readyz"),

  listCustomers: () => req<Customer[]>("/v1/customers"),
  getCustomer: (id: string) => req<Customer>(`/v1/customers/${id}`),
  createCustomer: (body: CustomerInput) =>
    req<Customer>("/v1/customers", { method: "POST", body: JSON.stringify(body) }),
  updateCustomer: (id: string, body: CustomerInput) =>
    req<Customer>(`/v1/customers/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteCustomer: (id: string) =>
    req<void>(`/v1/customers/${id}`, { method: "DELETE" }),

  getRaw: (id: string) => req<RawCustomer>(`/v1/debug/raw/${id}`),

  getPayment: (id: string, reveal = false) =>
    req<Payment>(`/v1/customers/${id}/payment${reveal ? "?reveal=true" : ""}`),
  upsertPayment: (id: string, body: PaymentInput) =>
    req<Payment>(`/v1/customers/${id}/payment`, { method: "POST", body: JSON.stringify(body) }),

  cryptoBOM: () => req<CryptoBOM>("/v1/assessment/crypto-bom"),
  setMode: (pqc: boolean) =>
    req<{ pqcMode: boolean }>("/v1/assessment/mode", {
      method: "POST",
      body: JSON.stringify({ pqc }),
    }),
  reset: () => req<{ status: string }>("/v1/assessment/reset", { method: "POST" }),
};
