# Fud AI as a server for your own devices. See "Your own server" in README.md.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p fud-ai

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home fud && install -d -o fud -g fud -m 700 /data
COPY --from=build /src/target/release/fud-ai /usr/local/bin/fud-ai
USER fud
ENV FUD_AI_HOME=/data
VOLUME /data
EXPOSE 4877
ENTRYPOINT ["fud-ai"]
