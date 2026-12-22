"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Customer, CustomerInput, RawCustomer } from "@/lib/types";

const empty: CustomerInput = { name: "", email: "", dob: "", phone: "", address: "" };

export function CustomersManager() {
  const [customers, setCustomers] = useState<Customer[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<CustomerInput>(empty);
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .listCustomers()
      .then((c) => {
        setCustomers(c ?? []);
        setError(null);
      })
      .catch((e) => setError(e.message));
  }, []);

  useEffect(load, [load]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      if (editing) await api.updateCustomer(editing, form);
      else await api.createCustomer(form);
      setForm(empty);
      setEditing(null);
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const edit = (c: Customer) => {
    setEditing(c.id);
    setForm({
      name: c.name,
      email: c.email,
      dob: c.dob ?? "",
      phone: c.phone ?? "",
      address: c.address ?? "",
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const remove = async (id: string) => {
    if (!confirm("Delete this customer?")) return;
    try {
      await api.deleteCustomer(id);
      if (openId === id) setOpenId(null);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <main>
      <p className="eyebrow">Customer data</p>
      <h1>Customers</h1>
      <p className="lede">
        Create records with PII. Sensitive fields (DOB, phone, address) are
        encrypted at rest by the backend. Expand a row to see the ciphertext the
        database actually holds.
      </p>

      <div className="card" style={{ marginBottom: 28 }}>
        <div className="section-head">
          <p className="eyebrow">{editing ? "Edit customer" : "New customer"}</p>
          {editing && (
            <button
              className="small"
              onClick={() => {
                setEditing(null);
                setForm(empty);
              }}
            >
              Cancel edit
            </button>
          )}
        </div>
        <div className="grid2">
          <label className="field">
            <span>Name</span>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </label>
          <label className="field">
            <span>Email</span>
            <input value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          </label>
          <label className="field">
            <span>Date of birth (encrypted)</span>
            <input value={form.dob} onChange={(e) => setForm({ ...form, dob: e.target.value })} placeholder="1990-05-21" />
          </label>
          <label className="field">
            <span>Phone (encrypted)</span>
            <input value={form.phone} onChange={(e) => setForm({ ...form, phone: e.target.value })} placeholder="+91 90000 00000" />
          </label>
          <label className="field" style={{ gridColumn: "1 / -1" }}>
            <span>Address (encrypted)</span>
            <input value={form.address} onChange={(e) => setForm({ ...form, address: e.target.value })} placeholder="Noida, India" />
          </label>
        </div>
        <div className="row" style={{ marginTop: 14 }}>
          <button className="primary" onClick={submit} disabled={busy || !form.name || !form.email}>
            {busy ? "Saving..." : editing ? "Save changes" : "Create customer"}
          </button>
          {error && <span className="error">{error}</span>}
        </div>
      </div>

      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Email</th>
              <th>DOB</th>
              <th>Phone</th>
              <th style={{ textAlign: "right" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {customers.length === 0 && (
              <tr>
                <td colSpan={5} className="muted" style={{ textAlign: "center", padding: 32 }}>
                  No customers yet.
                </td>
              </tr>
            )}
            {customers.map((c) => (
              <CustomerRow
                key={c.id}
                c={c}
                open={openId === c.id}
                onToggle={() => setOpenId(openId === c.id ? null : c.id)}
                onEdit={() => edit(c)}
                onDelete={() => remove(c.id)}
              />
            ))}
          </tbody>
        </table>
      </div>
    </main>
  );
}

function CustomerRow({
  c,
  open,
  onToggle,
  onEdit,
  onDelete,
}: {
  c: Customer;
  open: boolean;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <>
      <tr>
        <td>{c.name}</td>
        <td className="muted">{c.email}</td>
        <td className="mono">{c.dob || "—"}</td>
        <td className="mono">{c.phone || "—"}</td>
        <td style={{ textAlign: "right" }}>
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button className="small" onClick={onToggle}>
              {open ? "Hide" : "At rest"}
            </button>
            <button className="small" onClick={onEdit}>
              Edit
            </button>
            <button className="small danger" onClick={onDelete}>
              Delete
            </button>
          </div>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={5} style={{ background: "var(--panel-2)" }}>
            <RawReveal id={c.id} />
          </td>
        </tr>
      )}
    </>
  );
}

function RawReveal({ id }: { id: string }) {
  const [raw, setRaw] = useState<RawCustomer | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getRaw(id)
      .then(setRaw)
      .catch((e) => setError(e.message));
  }, [id]);

  if (error) return <p className="error">{error}</p>;
  if (!raw) return <p className="muted">Loading…</p>;

  const r = raw.stored_at_rest;
  const d = raw.decrypted_in_app;
  return (
    <div>
      <p className="muted" style={{ fontSize: 12 }}>
        {raw.note} Provider: <strong>{raw.provider}</strong>.
      </p>
      <div className="reveal">
        <div className="col cipher">
          <h4>Stored in Postgres (ciphertext)</h4>
          <div className="kv">
            <div className="k">dob_enc</div>
            <div className="v">{r.dob_enc || "—"}</div>
          </div>
          <div className="kv">
            <div className="k">phone_enc</div>
            <div className="v">{r.phone_enc || "—"}</div>
          </div>
          <div className="kv">
            <div className="k">address_enc</div>
            <div className="v">{r.address_enc || "—"}</div>
          </div>
        </div>
        <div className="col plain">
          <h4>Decrypted in app (in memory)</h4>
          <div className="kv">
            <div className="k">dob</div>
            <div className="v">{d.dob || "—"}</div>
          </div>
          <div className="kv">
            <div className="k">phone</div>
            <div className="v">{d.phone || "—"}</div>
          </div>
          <div className="kv">
            <div className="k">address</div>
            <div className="v">{d.address || "—"}</div>
          </div>
        </div>
      </div>
    </div>
  );
}
