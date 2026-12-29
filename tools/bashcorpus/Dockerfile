# The commands the corpus compares with, as Debian ships them.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends bc bsdextrautils file gawk jq ncal patch tree unzip xxd zip && rm -rf /var/lib/apt/lists/*
