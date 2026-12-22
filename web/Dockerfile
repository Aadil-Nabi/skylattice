# Serves the Next.js standalone build. Because the corporate TLS proxy blocks npm
# inside the container (same as Go modules), the app is BUILT ON THE HOST first:
#   cd web && npm install && npm run build
# then this image just runs the self-contained standalone output.
FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

# Standalone bundle (server.js + minimal node_modules), static assets, and public.
COPY .next/standalone ./
COPY .next/static ./.next/static
COPY public ./public

EXPOSE 3000
CMD ["node", "server.js"]
