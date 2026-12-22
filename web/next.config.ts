import type { NextConfig } from "next";

// Standalone output keeps the Docker runtime image tiny (no full node_modules).
// API calls are proxied at runtime by app/api/[...path]/route.ts using BACKEND_URL.
const nextConfig: NextConfig = {
  output: "standalone",
};

export default nextConfig;
