# The commands that ur bash's are compared with, as Debian ships them, for an ordinary user who may write in the
# repositories' folders and not beside them.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends bc binutils bsdextrautils bzip2 file gawk jq ncal net-tools patch procps python3 ripgrep tree unzip xxd xz-utils zip && rm -rf /var/lib/apt/lists/*
# ifconfig is a command of the system's folder, which an ordinary user's PATH doesn't name
RUN ln -s /usr/sbin/ifconfig /usr/bin/ifconfig
RUN useradd --uid 1000 --user-group --create-home user
COPY run.py /run.py
CMD ["python3", "-I", "/run.py"]
