FROM alpine:3.24
LABEL org.opencontainers.image.source="https://github.com/cyberqtw/pqc-doctor" \
      org.opencontainers.image.description="Post-quantum (ML-KEM) checks for TLS and SSH, with lab-tested remediation advice" \
      org.opencontainers.image.licenses="Apache-2.0"
# OpenSSL 3.5.x 與 OpenSSH 10.x 由 Alpine 3.24 提供；版本會寫進每份報告
# UID 用 1000：部分 Docker 主機上，容器內 UID >= 10000 的程序呼叫 getaddrinfo 會得到 EPERM
RUN apk add --no-cache openssl openssh-client curl ca-certificates tshark python3 tzdata \
 && adduser -D -u 1000 probe
WORKDIR /app
COPY pqc_doctor /app/pqc_doctor
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app
USER probe
ENTRYPOINT ["python3", "-m", "pqc_doctor"]
