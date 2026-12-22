"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

export function HealthDot() {
  const [ok, setOk] = useState<boolean | null>(null);

  useEffect(() => {
    let alive = true;
    const check = () =>
      api
        .ready()
        .then(() => alive && setOk(true))
        .catch(() => alive && setOk(false));
    check();
    const t = setInterval(check, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const cls = ok === null ? "" : ok ? "ok" : "down";
  const label = ok === null ? "checking" : ok ? "backend ready" : "backend down";
  return (
    <span className="health">
      <span className={`pip ${cls}`} />
      {label}
    </span>
  );
}
