# --- build stage ---
# Go 1.24+ brings crypto/mlkem into the standard library and negotiates hybrid
# X25519MLKEM768 in TLS by default, which this app's PQC migration lesson builds on.
FROM golang:1.27.5 AS build
WORKDIR /src

# Dependencies are vendored (see /vendor), so the build needs NO network. This
# also sidesteps corporate TLS-proxy interception of proxy.golang.org inside the
# build container. Refresh with `go mod vendor` on the host after changing deps.
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/latticedroid ./cmd/latticedroid

# --- runtime stage ---
# Root (default) distroless so the app can write the dev keystore volume without
# volume-ownership friction. This is a local teaching service, not production.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /out/latticedroid /app/latticedroid
# Keystore dir for the dev KEK and signing key (mount a volume to persist).
EXPOSE 8080
ENTRYPOINT ["/app/latticedroid"]
