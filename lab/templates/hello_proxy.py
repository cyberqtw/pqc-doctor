"""lab 用 TCP 代理：8443 轉送到本機 9443 的 HTTPS 伺服器（Python ssl，OpenSSL 3.5 預設群組）。用戶端的交握紀錄超過上限時停止轉送、保持連線，
模擬只讀第一個 TCP 區段、把後續資料丟棄的中間設備。上限 0 表示全部轉送。"""

import http.server
import socket
import ssl
import threading

LIMIT = int("@INCLUDE@")


def read(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            return None
        buf += d
    return buf


def down(up, cli):
    try:
        while d := up.recv(65536):
            cli.sendall(d)
        cli.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(cli):
    with cli, socket.create_connection(("127.0.0.1", 9443)) as up:
        threading.Thread(target=down, args=(up, cli), daemon=True).start()
        try:
            while head := read(cli, 5):
                body = read(cli, int.from_bytes(head[3:5], "big"))
                if body is None:
                    return
                if LIMIT and head[0] == 22 and len(body) > LIMIT:
                    while cli.recv(65536):  # 不轉送也不回應，等對方逾時
                        pass
                    return
                up.sendall(head + body)
        except OSError:
            pass


class Origin(http.server.ThreadingHTTPServer):
    """TLS 握手放在各自的執行緒，才能同時服務多條連線。"""

    def finish_request(self, request, client_address):
        with ctx.wrap_socket(request, server_side=True) as s:
            super().finish_request(s, client_address)

    def handle_error(self, request, client_address):
        pass


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
threading.Thread(target=Origin(("127.0.0.1", 9443), http.server.BaseHTTPRequestHandler).serve_forever, daemon=True).start()

with socket.create_server(("0.0.0.0", 8443)) as srv:
    while True:
        threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()
