# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. network-ids takes EVE events
# from its agents over HTTP and needs no other tool: Suricata runs on the sensors, not here (ADR 0070).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV NETWORK_IDS_DB=/data/network-ids.db
VOLUME /data
EXPOSE 8080
