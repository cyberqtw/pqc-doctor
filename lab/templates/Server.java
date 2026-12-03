import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class Server {
    public static void main(String[] a) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new FileInputStream("/certs/server.p12"), "changeit".toCharArray());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(ks, "changeit".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(8443);
        System.out.println("java " + System.getProperty("java.version") + " groups=" + System.getProperty("jdk.tls.namedGroups"));
        while (true) {
            SSLSocket s = (SSLSocket) ss.accept();
            new Thread(() -> {
                try (s) {
                    s.setSoTimeout(5000);
                    s.startHandshake();
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n".getBytes());
                } catch (Exception e) { }
            }).start();
        }
    }
}
