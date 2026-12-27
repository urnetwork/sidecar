# A person's Linux with nothing of ours in it: systemd, D-Bus and polkit, by which ur asks for the computer's unlock, and one person.
FROM archlinux:base
RUN pacman -Syu --noconfirm polkit && pacman -Scc --noconfirm && useradd -m -u 1000 ada
