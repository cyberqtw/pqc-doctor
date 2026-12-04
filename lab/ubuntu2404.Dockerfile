# 代表最常見的現況：Ubuntu 24.04 系統套件，OpenSSL 3.0.13、OpenSSH 9.6（2026-12-04 加 Postfix、Dovecot、strongSwan）
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx apache2 haproxy openssh-server ca-certificates postfix dovecot-imapd strongswan-swanctl charon-systemd \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A
