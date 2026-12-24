import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";
import { Nav } from "@/components/Nav";
import { HealthDot } from "@/components/HealthDot";

export const metadata: Metadata = {
  title: "LatticeDroid",
  description: "PQC assessment and migration demo console",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="shell">
          <header className="topbar">
            <Link href="/" className="brand" aria-label="LatticeDroid — home">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src="/logo/Latticedroid.png" alt="LatticeDroid" className="brand-logo" />
              <span className="sub">PQC console</span>
            </Link>
            <Nav />
            <span className="spacer" />
            <HealthDot />
          </header>
          {children}
        </div>
      </body>
    </html>
  );
}
