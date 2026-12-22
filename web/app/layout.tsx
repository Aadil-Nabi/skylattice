import type { Metadata } from "next";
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
            <span className="brand">
              LatticeDroid<span className="dot">.</span>
              <span className="sub">PQC console</span>
            </span>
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
