# The commands that ur bash's are compared with, as Debian ships them, for an ordinary user who may write in the
# repositories' folders and not beside them.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends bc binutils bsdextrautils bzip2 file gawk jq ncal patch procps python3 ripgrep tree unzip xxd xz-utils zip && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 1000 --user-group --create-home user
COPY run.py /run.py
CMD ["python3", "-I", "/run.py"]
