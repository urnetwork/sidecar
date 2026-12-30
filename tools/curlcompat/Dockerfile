# The curl that ur bash's is compared with, as Debian ships it, for an ordinary user.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 1000 --user-group --create-home user
COPY inside /inside
CMD ["/inside"]
