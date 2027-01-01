#!/usr/bin/env python3
"""修補驗證矩陣：每種軟體跑「舊版或舊函式庫、新版預設、寫死傳統清單、套用修補片段」，
用 pqc-doctor 掃描並比對預期結果。只在本機 docker 網路內進行。

用法：python3 lab/run_matrix.py [--keep] [--only nginx] [--jobs 4]
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import pathlib
import shutil
import subprocess
import sys
import time

LAB = pathlib.Path(__file__).resolve().parent
ROOT = LAB.parent
WORK = LAB / "work"
NET = "pqc-lab"
SCANNER = "pqc-doctor:dev"
UBUNTU = "pqc-lab-ubuntu2404:1"
PREFIX = "pqclab-"

NGINX_SNIPPET = "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;"
NGINX_PINNED = "ssl_ecdh_curve X25519:prime256v1:secp384r1;"
APACHE_SNIPPET = "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1"
APACHE_PINNED = "SSLOpenSSLConfCmd Groups X25519:secp256r1:secp384r1"
HAPROXY_SNIPPET = "ssl-default-bind-curves X25519MLKEM768:X25519:P-256"
HAPROXY_PINNED = "ssl-default-bind-curves X25519:P-256"
CADDY_SNIPPET = "{\n        curves x25519mlkem768 x25519 secp256r1\n    }"
CADDY_PINNED = "{\n        curves x25519 secp256r1\n    }"
TRAEFIK_SNIPPET = "curvePreferences: [X25519MLKEM768, X25519, CurveP256]"
TRAEFIK_PINNED = "curvePreferences: [X25519, CurveP256]"
NODE_SNIPPET = "ecdhCurve: 'X25519MLKEM768:X25519:P-256',"
NODE_PINNED = "ecdhCurve: 'X25519:P-256',"
JAVA_SNIPPET = "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1"
JAVA_PINNED = "-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1"
SSH_SNIPPET = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org"

APK_SSHD = "apk add -q --no-cache openssh-server >/dev/null && ssh-keygen -A >/dev/null && exec /usr/sbin/sshd -D -e {opt}"

# CNSA 2.0：ML-KEM-1024 混合群組放第一位，保留 X25519MLKEM768 給一般用戶端
NGINX_CNSA2 = "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:prime256v1:secp384r1;"
APACHE_CNSA2 = "SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp256r1:secp384r1"
HAPROXY_CNSA2 = "ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256"
NODE_CNSA2 = "ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256',"
JAVA_CNSA2 = "-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp256r1,secp384r1"
TRAEFIK_CNSA2 = "curvePreferences: [SecP384r1MLKEM1024, X25519MLKEM768, X25519, CurveP256]"
CADDY_CNSA2 = "{\n        curves secp384r1mlkem1024 x25519mlkem768 x25519 secp256r1\n    }"
# TLS 1.2 DHE：加一張 RSA 憑證與 ffdhe2048 參數，開放 DHE-RSA 套件
NGINX_DHE = ("ssl_certificate /certs/rsa.crt; ssl_certificate_key /certs/rsa.key; ssl_dhparam /certs/dh2048.pem; "
             "ssl_ciphers DHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;")
# NSA 六步指引第 2 步（--profile cnsa2 的弱選項檢查）：國家安全系統只留 CNSA 群組與 AES-256 套件
NGINX_STRICT = ("ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1; "
                "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384; "
                "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;")
APACHE_STRICT = ("SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:secp384r1\n    "
                 "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\n    "
                 "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384")
HAPROXY_STRICT = ("ssl-default-bind-options ssl-min-ver TLSv1.2\n    ssl-default-bind-curves SecP384r1MLKEM1024:P-384\n    "
                  "ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\n    "
                  "ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384")
# 舊協定：開 TLS 1.0 並把安全等級降到 0（偵測用）
HAPROXY_LEGACY = "ssl-default-bind-options ssl-min-ver TLSv1.0\n    ssl-default-bind-ciphers DEFAULT:@SECLEVEL=0"
# OpenSSH 10.6：ssh-keygen -A 會產生 ssh-mldsa44-ed25519 主機金鑰；sshd_config 明確列出 HostKey 時要自己加上
EDGE_SSHD = "apk add -q --no-cache openssh-server openssh-keygen >/dev/null && ssh-keygen -A >/dev/null && exec /usr/sbin/sshd -D -e {opt}"
CLASSIC_HOSTKEYS = ("-o HostKey=/etc/ssh/ssh_host_ed25519_key -o HostKey=/etc/ssh/ssh_host_ecdsa_key "
                    "-o HostKey=/etc/ssh/ssh_host_rsa_key")
MLDSA_HOSTKEYS = "-o HostKey=/etc/ssh/ssh_host_mldsa44_ed25519_key " + CLASSIC_HOSTKEYS

# STARTTLS（2026-12-04 新增）：Postfix（SMTP 25）與 Dovecot（IMAP 143）
POSTFIX_BASE = ("postconf -e myhostname=lab.test smtpd_tls_cert_file=/certs/server.crt smtpd_tls_key_file=/certs/server.key "
                "smtpd_tls_security_level=may maillog_file=/dev/stdout")
POSTFIX_PINNED = "tls_eecdh_auto_curves='X25519 prime256v1 secp384r1'"
POSTFIX_SNIPPET = "tls_eecdh_auto_curves='X25519MLKEM768 X25519 prime256v1 secp384r1'"
APK_POSTFIX = "apk add -q --no-cache postfix >/dev/null && " + POSTFIX_BASE + " {opt} && exec postfix start-fg"
APT_POSTFIX = POSTFIX_BASE + " {opt} && exec postfix start-fg"
DOVECOT_PINNED = "ssl_curve_list = X25519:prime256v1:secp384r1"
DOVECOT_SNIPPET = "ssl_curve_list = X25519MLKEM768:X25519:prime256v1:secp384r1"
APK_DOVECOT = "apk add -q --no-cache dovecot >/dev/null && exec dovecot -F -c /lab/dovecot.conf"

# IKEv2（2026-12-04 新增）：strongSwan 只回應 IKE_SA_INIT，PSK 與子網都是 lab 假值
SWAN_DEFAULT = "default"
SWAN_PINNED = "aes256gcm16-prfsha256-ecp256"
SWAN_SNIPPET = "aes256gcm16-prfsha256-x25519-ke1_mlkem768-ke1_none, aes256gcm16-prfsha384-ecp384"
SWAN_CNSA2 = "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"
SWAN_LEGACY = "aes256-sha256-modp2048, 3des-sha1-modp1024"
APK_SWAN = ("apk add -q --no-cache strongswan >/dev/null && (/usr/lib/strongswan/charon >/tmp/charon.log 2>&1 &) && sleep 3 "
            "&& swanctl --load-all --file /lab/swanctl.conf && exec tail -f /tmp/charon.log")
APT_SWAN = ("(/usr/sbin/charon-systemd >/tmp/charon.log 2>&1 &) && sleep 3 && swanctl --load-all --file /lab/swanctl.conf{tail}")



def case(name, remedy, kind, image, conf, include, expect, cmd=None, conf_path=None, extra=None, port=None, starttls=None, caps=()):
    return dict(name=name, remedy=remedy, kind=kind, image=image, conf=conf, include=include,
                expect=expect, cmd=cmd, conf_path=conf_path, extra=extra or {}, port=port, starttls=starttls, caps=caps)


CASES = [
    # nginx
    case("nginx-ubuntu2404-default", "nginx", "tls", UBUNTU, "nginx.conf", "", "no_pqc",
         cmd=["nginx", "-g", "daemon off;"], conf_path="/etc/nginx/nginx.conf"),
    case("nginx-ubuntu2404-snippet", "nginx", "configtest", UBUNTU, "nginx.conf", NGINX_SNIPPET, "configtest_fail",
         cmd=["nginx", "-t"], conf_path="/etc/nginx/nginx.conf"),
    case("nginx-alpine-default", "nginx", "tls", "nginx:alpine", "nginx.conf", "", "pqc_default", conf_path="/etc/nginx/nginx.conf"),
    case("nginx-alpine-pinned", "nginx", "tls", "nginx:alpine", "nginx.conf", NGINX_PINNED, "no_pqc", conf_path="/etc/nginx/nginx.conf"),
    case("nginx-alpine-snippet", "nginx", "tls", "nginx:alpine", "nginx.conf", NGINX_SNIPPET, "pqc_default", conf_path="/etc/nginx/nginx.conf"),
    # Apache httpd
    case("apache-ubuntu2404-default", "apache", "tls", UBUNTU, "httpd.conf", "", "no_pqc",
         cmd=["apache2", "-f", "/lab/httpd.conf", "-DFOREGROUND"], conf_path="/lab/httpd.conf",
         extra={"ROOT": "/usr/lib/apache2", "USER": "www-data", "UNIXD": ""}),
    case("apache-ubuntu2404-snippet", "apache", "configtest", UBUNTU, "httpd.conf", APACHE_SNIPPET, "configtest_fail",
         cmd=["apache2", "-f", "/lab/httpd.conf", "-DFOREGROUND"], conf_path="/lab/httpd.conf",
         extra={"ROOT": "/usr/lib/apache2", "USER": "www-data", "UNIXD": ""}),
    *[case(f"apache-trixie-{v}", "apache", "tls", "httpd:2.4", "httpd.conf", inc, exp,
           cmd=["httpd", "-f", "/lab/httpd.conf", "-DFOREGROUND"], conf_path="/lab/httpd.conf",
           extra={"ROOT": "/usr/local/apache2", "USER": "daemon", "UNIXD": "LoadModule unixd_module modules/mod_unixd.so"})
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", APACHE_PINNED, "no_pqc"), ("snippet", APACHE_SNIPPET, "pqc_default"))],
    # HAProxy
    case("haproxy-ubuntu2404-default", "haproxy", "tls", UBUNTU, "haproxy.cfg", "", "no_pqc",
         cmd=["haproxy", "-f", "/lab/haproxy.cfg", "-db"], conf_path="/lab/haproxy.cfg"),
    *[case(f"haproxy-trixie-{v}", "haproxy", "tls", "haproxy:lts", "haproxy.cfg", inc, exp,
           cmd=["haproxy", "-f", "/lab/haproxy.cfg", "-db"], conf_path="/lab/haproxy.cfg")
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", HAPROXY_PINNED, "no_pqc"), ("snippet", HAPROXY_SNIPPET, "pqc_default"))],
    # Caddy
    case("caddy-2.8-default", "caddy", "tls", "caddy:2.8-alpine", "Caddyfile", "", "no_pqc",
         cmd=["caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"], conf_path="/lab/Caddyfile"),
    *[case(f"caddy-2.11-{v}", "caddy", "tls", "caddy:alpine", "Caddyfile", inc, exp,
           cmd=["caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"], conf_path="/lab/Caddyfile")
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", CADDY_PINNED, "no_pqc"), ("snippet", CADDY_SNIPPET, "pqc_default"))],
    # Traefik（Go）
    case("traefik-3.1-default", "go", "tls", "traefik:v3.1", "traefik.yml", "", "no_pqc",
         cmd=["traefik", "--entrypoints.websecure.address=:8443", "--providers.file.filename=/lab/traefik.yml"], conf_path="/lab/traefik.yml"),
    *[case(f"traefik-3.8-{v}", "go", "tls", "traefik:latest", "traefik.yml", inc, exp,
           cmd=["traefik", "--entrypoints.websecure.address=:8443", "--providers.file.filename=/lab/traefik.yml"], conf_path="/lab/traefik.yml")
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", TRAEFIK_PINNED, "no_pqc"), ("snippet", TRAEFIK_SNIPPET, "pqc_default"))],
    # Node.js
    case("node-20-default", "nodejs", "tls", "node:20-alpine", "server.js", "", "no_pqc",
         cmd=["node", "/lab/server.js"], conf_path="/lab/server.js"),
    *[case(f"node-24-{v}", "nodejs", "tls", "node:24-alpine", "server.js", inc, exp,
           cmd=["node", "/lab/server.js"], conf_path="/lab/server.js")
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", NODE_PINNED, "no_pqc"), ("snippet", NODE_SNIPPET, "pqc_default"))],
    # Java（JSSE）
    case("java-21-default", "java", "tls", "eclipse-temurin:21-jdk", "Server.java", "", "no_pqc",
         cmd=["java", "/lab/Server.java"], conf_path="/lab/Server.java"),
    # 2026-11-24 逐版測試：25.0.1 到 25.0.4 不支援，25.0.5 起預設支援（JEP 527 回移）
    case("java-25.0.4-default", "java", "tls", "eclipse-temurin:25.0.4_7-jdk", "Server.java", "", "no_pqc",
         cmd=["java", "/lab/Server.java"], conf_path="/lab/Server.java"),
    case("java-25.0.4-snippet", "java", "tls", "eclipse-temurin:25.0.4_7-jdk", "Server.java", "", "no_pqc",
         cmd=["java", JAVA_SNIPPET, "/lab/Server.java"], conf_path="/lab/Server.java"),
    case("java-25.0.5-default", "java", "tls", "eclipse-temurin:25.0.5_8-jdk", "Server.java", "", "pqc_default",
         cmd=["java", "/lab/Server.java"], conf_path="/lab/Server.java"),
    *[case(f"java-27-{v}", "java", "tls", "eclipse-temurin:27-jdk", "Server.java", "", exp,
           cmd=["java", *opt, "/lab/Server.java"], conf_path="/lab/Server.java")
      for v, opt, exp in (("default", [], "pqc_default"), ("pinned", [JAVA_PINNED], "no_pqc"), ("snippet", [JAVA_SNIPPET], "pqc_default"))],
    # OpenSSH
    case("openssh-ubuntu2404-default", "openssh", "ssh", UBUNTU, None, "", "pqc_sntrup_only", cmd=["/usr/sbin/sshd", "-D", "-e"]),
    case("openssh-ubuntu2404-snippet", "openssh", "configtest", UBUNTU, None, "", "configtest_fail",
         cmd=["/usr/sbin/sshd", "-t", "-o", f"KexAlgorithms={SSH_SNIPPET}"]),
    case("openssh-alpine3.21-default", "openssh", "ssh", "alpine:3.21", None, "", "pqc_mlkem",
         cmd=["sh", "-c", APK_SSHD.format(opt="")]),
    case("openssh-alpine3.21-snippet", "openssh", "ssh", "alpine:3.21", None, "", "pqc_mlkem_first",
         cmd=["sh", "-c", APK_SSHD.format(opt=f"-o KexAlgorithms={SSH_SNIPPET}")]),
    case("openssh-alpine3.24-default", "openssh", "ssh", "alpine:3.24", None, "", "pqc_mlkem_first",
         cmd=["sh", "-c", APK_SSHD.format(opt="")]),

    # ---- 2026-12-03 起：NSA 公告後新增的檢查 ----
    # CNSA 2.0（--profile cnsa2）：只給 SecP384r1MLKEM1024 與 MLKEM1024 時能否握手
    case("cnsa2-nginx-alpine-default", "nginx-cnsa2", "tls-cnsa2", "nginx:alpine", "nginx.conf", "", "cnsa2_kex_no", conf_path="/etc/nginx/nginx.conf"),
    case("cnsa2-nginx-alpine-snippet", "nginx-cnsa2", "tls-cnsa2", "nginx:alpine", "nginx.conf", NGINX_CNSA2, "cnsa2_kex_ok", conf_path="/etc/nginx/nginx.conf"),
    *[case(f"cnsa2-apache-trixie-{v}", "apache-cnsa2", "tls-cnsa2", "httpd:2.4", "httpd.conf", inc, exp,
           cmd=["httpd", "-f", "/lab/httpd.conf", "-DFOREGROUND"], conf_path="/lab/httpd.conf",
           extra={"ROOT": "/usr/local/apache2", "USER": "daemon", "UNIXD": "LoadModule unixd_module modules/mod_unixd.so"})
      for v, inc, exp in (("default", "", "cnsa2_kex_no"), ("snippet", APACHE_CNSA2, "cnsa2_kex_ok"))],
    *[case(f"cnsa2-haproxy-trixie-{v}", "haproxy-cnsa2", "tls-cnsa2", "haproxy:lts", "haproxy.cfg", inc, exp,
           cmd=["haproxy", "-f", "/lab/haproxy.cfg", "-db"], conf_path="/lab/haproxy.cfg")
      for v, inc, exp in (("default", "", "cnsa2_kex_no"), ("snippet", HAPROXY_CNSA2, "cnsa2_kex_ok"))],
    # Caddy 2.11.9 預設不提供 ML-KEM-1024，curves 也不認得 secp384r1mlkem1024（設定被拒、無法啟動）
    case("cnsa2-caddy-2.11-default", "caddy-cnsa2", "tls-cnsa2", "caddy:alpine", "Caddyfile", "", "cnsa2_kex_no",
         cmd=["caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"], conf_path="/lab/Caddyfile"),
    case("cnsa2-caddy-2.11-snippet", "caddy-cnsa2", "configtest", "caddy:alpine", "Caddyfile", CADDY_CNSA2, "configtest_fail",
         cmd=["caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"], conf_path="/lab/Caddyfile"),
    # Traefik 3.8（Go 1.27）預設就接受 SecP384r1MLKEM1024；寫死舊清單會失去
    *[case(f"cnsa2-traefik-3.8-{v}", "go-cnsa2", "tls-cnsa2", "traefik:latest", "traefik.yml", inc, exp,
           cmd=["traefik", "--entrypoints.websecure.address=:8443", "--providers.file.filename=/lab/traefik.yml"], conf_path="/lab/traefik.yml")
      for v, inc, exp in (("default", "", "cnsa2_kex_ok"), ("pinned", TRAEFIK_PINNED, "cnsa2_kex_no"), ("snippet", TRAEFIK_CNSA2, "cnsa2_kex_ok"))],
    *[case(f"cnsa2-node-24-{v}", "nodejs-cnsa2", "tls-cnsa2", "node:24-alpine", "server.js", inc, exp,
           cmd=["node", "/lab/server.js"], conf_path="/lab/server.js")
      for v, inc, exp in (("default", "", "cnsa2_kex_no"), ("snippet", NODE_CNSA2, "cnsa2_kex_ok"))],
    *[case(f"cnsa2-java-27-{v}", "java-cnsa2", "tls-cnsa2", "eclipse-temurin:27-jdk", "Server.java", "", exp,
           cmd=["java", *opt, "/lab/Server.java"], conf_path="/lab/Server.java")
      for v, opt, exp in (("default", [], "cnsa2_kex_no"), ("snippet", [JAVA_CNSA2], "cnsa2_kex_ok"))],
    # TLS 1.2 有限體 DHE 偵測
    case("dhe-nginx-alpine-default", "-", "tls-dhe", "nginx:alpine", "nginx.conf", "", "dhe_rejected", conf_path="/etc/nginx/nginx.conf"),
    case("dhe-nginx-alpine-enabled", "-", "tls-dhe", "nginx:alpine", "nginx.conf", NGINX_DHE, "dhe_accepted", conf_path="/etc/nginx/nginx.conf"),
    # NSA 六步指引第 2 步：弱曲線、ffdhe、非 CNSA 1.0 的 TLS 1.2 套件、TLS 1.0／1.1（2026-12-04 新增）
    *[case(f"weak-nginx-alpine-{v}", "nginx-cnsa-strict", "tls-weak", "nginx:alpine", "nginx.conf", inc, exp, conf_path="/etc/nginx/nginx.conf")
      for v, inc, exp in (("default", "", "weak:ec,ffdhe,tls12"), ("strict", NGINX_STRICT, "weak:none+kex"))],
    *[case(f"weak-apache-trixie-{v}", "apache-cnsa-strict", "tls-weak", "httpd:2.4", "httpd.conf", inc, exp,
           cmd=["httpd", "-f", "/lab/httpd.conf", "-DFOREGROUND"], conf_path="/lab/httpd.conf",
           extra={"ROOT": "/usr/local/apache2", "USER": "daemon", "UNIXD": "LoadModule unixd_module modules/mod_unixd.so"})
      for v, inc, exp in (("default", "", "weak:ec,ffdhe,tls12"), ("strict", APACHE_STRICT, "weak:none+kex"))],
    *[case(f"weak-haproxy-trixie-{v}", "haproxy-cnsa-strict", "tls-weak", "haproxy:lts", "haproxy.cfg", inc, exp,
           cmd=["haproxy", "-f", "/lab/haproxy.cfg", "-db"], conf_path="/lab/haproxy.cfg")
      for v, inc, exp in (("default", "", "weak:ec,ffdhe,tls12"), ("strict", HAPROXY_STRICT, "weak:none+kex"),
                          ("legacy", HAPROXY_LEGACY, "weak:ec,ffdhe,legacy,tls12"))],
    # SSH 主機金鑰軸
    case("hostkey-alpine3.24-default", "openssh-mldsa-hostkey", "ssh-hostkey", "alpine:3.24", None, "", "hostkey_flagged",
         cmd=["sh", "-c", APK_SSHD.format(opt="")]),
    case("hostkey-edge-default", "openssh-mldsa-hostkey", "ssh-hostkey", "alpine:edge", None, "", "hostkey_pqc",
         cmd=["sh", "-c", EDGE_SSHD.format(opt="")]),
    case("hostkey-edge-pinned", "openssh-mldsa-hostkey", "ssh-hostkey", "alpine:edge", None, "", "hostkey_flagged",
         cmd=["sh", "-c", EDGE_SSHD.format(opt=CLASSIC_HOSTKEYS)]),
    case("hostkey-edge-snippet", "openssh-mldsa-hostkey", "ssh-hostkey", "alpine:edge", None, "", "hostkey_pqc",
         cmd=["sh", "-c", EDGE_SSHD.format(opt=MLDSA_HOSTKEYS)]),

    # ---- 2026-12-04：STARTTLS（0.5.1）----
    case("postfix-ubuntu2404-default", "postfix", "tls", UBUNTU, None, "", "no_pqc",
         cmd=["sh", "-c", APT_POSTFIX.format(opt="")], port=25, starttls="smtp"),
    case("postfix-ubuntu2404-snippet", "postfix", "tls", UBUNTU, None, "", "no_pqc",
         cmd=["sh", "-c", APT_POSTFIX.format(opt=POSTFIX_SNIPPET)], port=25, starttls="smtp"),
    *[case(f"postfix-alpine3.24-{v}", "postfix", "tls", "alpine:3.24", None, "", exp,
           cmd=["sh", "-c", APK_POSTFIX.format(opt=opt)], port=25, starttls="smtp")
      for v, opt, exp in (("default", "", "pqc_default"), ("pinned", POSTFIX_PINNED, "no_pqc"), ("snippet", POSTFIX_SNIPPET, "pqc_default"))],
    case("dovecot-ubuntu2404-default", "dovecot", "tls", UBUNTU, "dovecot23.conf", "", "no_pqc",
         cmd=["dovecot", "-F", "-c", "/lab/dovecot.conf"], conf_path="/lab/dovecot.conf", port=143, starttls="imap"),
    *[case(f"dovecot-alpine3.24-{v}", "dovecot", "tls", "alpine:3.24", "dovecot.conf", inc, exp,
           cmd=["sh", "-c", APK_DOVECOT], conf_path="/lab/dovecot.conf", port=143, starttls="imap")
      for v, inc, exp in (("default", "", "pqc_default"), ("pinned", DOVECOT_PINNED, "no_pqc"), ("snippet", DOVECOT_SNIPPET, "pqc_default"))],

    # ---- 2026-12-04：IKEv2（0.6.0）----
    case("strongswan-ubuntu2404-default", "strongswan", "ike", UBUNTU, "swanctl.conf", SWAN_DEFAULT, "no_pqc",
         cmd=["sh", "-c", APT_SWAN.format(tail=" && exec tail -f /tmp/charon.log")], conf_path="/lab/swanctl.conf", port=500, caps=("NET_ADMIN",)),
    case("strongswan-ubuntu2404-snippet", "strongswan", "configtest", UBUNTU, "swanctl.conf", SWAN_SNIPPET, "configtest_fail",
         cmd=["sh", "-c", APT_SWAN.format(tail="")], conf_path="/lab/swanctl.conf", caps=("NET_ADMIN",)),
    *[case(f"strongswan-alpine3.24-{v}", "strongswan", kind, "alpine:3.24", "swanctl.conf", inc, exp,
           cmd=["sh", "-c", APK_SWAN], conf_path="/lab/swanctl.conf", port=500, caps=("NET_ADMIN",))
      for v, kind, inc, exp in (("default", "ike", SWAN_DEFAULT, "no_pqc"), ("pinned", "ike", SWAN_PINNED, "no_pqc"),
                                ("snippet", "ike", SWAN_SNIPPET, "pqc_mlkem"), ("cnsa2", "ike-cnsa2", SWAN_CNSA2, "cnsa2_kex_ok"),
                                ("legacy", "ike-legacy", SWAN_LEGACY, "legacy:cipher,group"),
                                # proposals = default 作為回應端仍接受 3DES／SHA-1；修補片段明確列出提案後不接受
                                ("default-weak", "ike-legacy", SWAN_DEFAULT, "legacy:cipher"),
                                ("snippet-weak", "ike-legacy", SWAN_SNIPPET, "legacy:none"))],

    # ---- 2027-01-01：大型 ClientHello（0.7.0）----
    # 同一台 OpenSSL 3.5 伺服器前放代理：超過 1400 位元組的交握紀錄不轉送（模擬只看第一個 TCP 區段的設備），與正常轉送的對照組
    *[case(f"hello-proxy-{v}", "-", "tls", SCANNER, "hello_proxy.py", limit, exp, cmd=["python3", "/lab/hello_proxy.py"], conf_path="/lab/hello_proxy.py")
      for v, limit, exp in (("drop", "1400", "large_hello"), ("pass", "0", "pqc_default"))],
]


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, capture_output=True, text=True, **kw)


def prepare():
    if WORK.exists():
        shutil.rmtree(WORK)
    (WORK / "certs").mkdir(parents=True)
    sh(["docker", "run", "--rm", "--user", "1000", "-v", f"{WORK / 'certs'}:/c", "--entrypoint", "sh", SCANNER, "-c",
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=lab.test "
        "-addext subjectAltName=DNS:lab.test -keyout /c/server.key -out /c/server.crt 2>/dev/null && cat /c/server.crt /c/server.key > /c/server.pem"
        " && openssl pkcs12 -export -in /c/server.crt -inkey /c/server.key -out /c/server.p12 -passout pass:changeit"
        " && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=lab.test -addext subjectAltName=DNS:lab.test"
        " -keyout /c/rsa.key -out /c/rsa.crt 2>/dev/null"
        " && openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out /c/dh2048.pem"])
    for f in (WORK / "certs").iterdir():
        f.chmod(0o644)  # 測試用拋棄式金鑰，讓非 root 的 haproxy 讀得到
    sh(["docker", "build", "-q", "-t", UBUNTU, "-f", str(LAB / "ubuntu2404.Dockerfile"), str(LAB)])
    sh(["docker", "network", "create", NET], check=False)


def render(c):
    if not c["conf"]:
        return None
    text = (LAB / "templates" / c["conf"]).read_text().replace("@INCLUDE@", c["include"])
    for k, v in c["extra"].items():
        text = text.replace(f"@{k}@", v)
    d = WORK / c["name"]
    d.mkdir(parents=True, exist_ok=True)
    p = d / c["conf"]
    p.write_text(text)
    p.chmod(0o644)
    d.chmod(0o755)
    return p


def start(c):
    name = PREFIX + c["name"]
    sh(["docker", "rm", "-f", name], check=False)
    args = ["docker", "run", "--name", name, "--network", NET, "--network-alias", c["name"],
            "-v", f"{WORK / 'certs'}:/certs:ro"]
    p = render(c)
    if p:
        args += ["-v", f"{p}:{c['conf_path']}:ro"]
    for cap in c.get("caps") or ():
        args += ["--cap-add", cap]
    if c["kind"] == "configtest":
        # 語法檢查或直接啟動：8 秒內以非 0 結束視為設定被拒；仍在執行視為接受
        try:
            r = sh(args + ["--rm", "--entrypoint", c["cmd"][0], c["image"], *c["cmd"][1:]], check=False, timeout=8)
            return {"exit": r.returncode, "log": (r.stdout + r.stderr)[-600:]}
        except subprocess.TimeoutExpired:
            sh(["docker", "rm", "-f", name], check=False)
            return {"exit": 0, "log": "still running after 8s"}
    args += ["-d", "--memory", "1g"]
    if c["cmd"]:
        args += ["--entrypoint", c["cmd"][0], c["image"], *c["cmd"][1:]]
    else:
        args += [c["image"]]
    sh(args)
    return None


def scan(c):
    is_tls = c["kind"].startswith("tls")
    is_ike = c["kind"].startswith("ike")
    sub = "scan" if is_tls else ("ike" if is_ike else "ssh")
    target = f"{c['name']}:{c['port'] or (8443 if is_tls else 22)}"
    extra = ["--sni", "lab.test", "--timeout", "6"] if is_tls else []
    if c["starttls"]:
        extra += ["--starttls", c["starttls"]]
    if c["kind"] in ("tls-cnsa2", "tls-weak", "ike-cnsa2"):
        extra += ["--profile", "cnsa2"]
    for _ in range(20):
        r = sh(["docker", "run", "--rm", "--network", NET, SCANNER, sub, target, *extra,
                "--json", "-"], check=False)
        try:
            res = json.loads(r.stdout)["results"][0]
        except (json.JSONDecodeError, KeyError, IndexError):
            res = {"verdict": {"kex": "scanner_error"}, "error": r.stderr[-300:]}
        # pqc_supported＝預設模式暫時失敗（Traefik 的 file provider 剛載入時偶發）；no_common＝strongSwan 還沒載入設定；重測
        if res.get("verdict", {}).get("kex") not in ("unreachable", "pqc_supported", "no_common"):
            return res
        time.sleep(3)  # 服務還在啟動或在容器內安裝套件
    return res


def actual(c, res, ct):
    if c["kind"] == "configtest":
        return "configtest_fail" if ct["exit"] != 0 else "configtest_ok"
    k = res["verdict"]["kex"]
    if k in ("unreachable", "scanner_error"):
        return k
    if res["verdict"].get("large_hello"):
        return "large_hello"
    if c["kind"] == "tls-cnsa2":
        return "cnsa2_kex_ok" if (res["verdict"].get("cnsa2") or {}).get("kex") else "cnsa2_kex_no"
    if c["kind"] == "tls-weak":
        cn = res["verdict"].get("cnsa2") or {}
        kinds = sorted(k for k, _ in cn.get("weak_accepted") or [])
        return "weak:" + (",".join(kinds) or "none") + ("+kex" if cn.get("kex") else "")
    if c["kind"] == "tls-dhe":
        return "dhe_accepted" if (res["verdict"].get("inventory") or {}).get("tls12_dhe") else "dhe_rejected"
    if c["kind"] == "ike-cnsa2":
        return "cnsa2_kex_ok" if (res["verdict"].get("cnsa2") or {}).get("kex") else "cnsa2_kex_no"
    if c["kind"] == "ike-legacy":
        codes = {f["code"] for f in res["verdict"].get("findings") or []}
        kinds = [k for k, code in (("cipher", "ike_legacy_cipher"), ("group", "ike_legacy")) if code in codes]
        return "legacy:" + (",".join(kinds) or "none")
    if c["kind"] == "ssh-hostkey":
        return f"hostkey_{res['verdict'].get('hostkey')}"
    if c["kind"] == "ssh" and k == "pqc_mlkem":
        first = (res.get("server_kex") or [None])[0]
        return "pqc_mlkem_first" if first in res.get("server_mlkem", []) else "pqc_mlkem"
    return k


def is_ike_kind(c):
    return c["kind"].startswith("ike")


def logs(name):
    r = sh(["docker", "logs", "--tail", "15", PREFIX + name], check=False)
    return (r.stdout + r.stderr)[-800:]


def run_case(c, keep=False):
    ct = start(c)
    res = scan(c) if c["kind"] != "configtest" else None
    got = actual(c, res, ct)
    row = {"case": c["name"], "remedy": c["remedy"], "image": c["image"], "include": c["include"],
           "expect": c["expect"], "got": got, "pass": got == c["expect"]}
    if c["kind"].startswith("tls") and res and "modes" in res:
        row["default_group"] = res["modes"]["default"].get("group")
        if c["starttls"]:
            row["software"] = (res.get("fingerprint") or {}).get("primary")
            row["greeting"] = (res.get("fingerprint") or {}).get("greeting")
        if "cnsa2_kex" in res["modes"]:
            row["cnsa2_group"] = res["modes"]["cnsa2_kex"].get("group") or res["modes"]["cnsa2_kex"].get("error")
        if c["kind"] == "tls-dhe":
            row["tls12_dhe"] = res["modes"].get("tls12_dhe", {}).get("group")
        if c["kind"] == "tls-weak":
            row["weak_accepted"] = (res["verdict"].get("cnsa2") or {}).get("weak_accepted")
    if is_ike_kind(c) and res:
        row["chosen"] = res.get("chosen")
        row["modes"] = {k: x.get("status") for k, x in (res.get("modes") or {}).items()}
    if c["kind"].startswith("ssh") and res:
        row["banner"] = res.get("banner")
        row["server_kex_first"] = (res.get("server_kex") or [None])[0]
        row["server_hostkeys"] = res.get("server_hostkeys")
    if ct:
        row["log"] = ct["log"]
    if not row["pass"] and c["kind"] != "configtest":
        row["log"] = logs(c["name"])
    print(f"{'PASS' if row['pass'] else 'FAIL'}  {c['name']:32s} expect={c['expect']:18s} got={got}", flush=True)
    if not keep:
        sh(["docker", "rm", "-f", PREFIX + c["name"]], check=False)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留容器以便除錯")
    ap.add_argument("--only", help="只跑名稱含此字串的案例")
    ap.add_argument("--jobs", type=int, default=4, help="同時執行的案例數（每個案例一個服務容器加一個掃描容器）")
    a = ap.parse_args()
    cases = [c for c in CASES if not a.only or a.only in c["name"]]
    prepare()
    try:
        with cf.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
            rows = list(ex.map(lambda c: run_case(c, a.keep), cases))
    finally:
        if not a.keep:
            sh(["docker", "network", "rm", NET], check=False)
    images = {c["image"]: sh(["docker", "image", "inspect", "-f", "{{.Id}}", c["image"]], check=False).stdout.strip()[:19] for c in cases}
    out = {"date": dt.date.today().isoformat(), "scanner": SCANNER, "images": images, "results": rows}
    stamp = dt.date.today().strftime("%Y%m%d") + (f"-only-{a.only}" if a.only else "")  # 部分重跑不覆蓋整輪結果
    (LAB / f"results-{stamp}.json").write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"\n{sum(r['pass'] for r in rows)}/{len(rows)} 通過，結果寫入 lab/results-{stamp}.json")
    sys.exit(0 if all(r["pass"] for r in rows) else 1)


if __name__ == "__main__":
    main()
