/*
 * Copyright (c) 2026, FusionAuth, All Rights Reserved
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.fusionauth.http.client.stage3;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;
import io.fusionauth.http.server.ThreadSafeCountingInstrumenter;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class Stage3ClientIntegrationTest {
  private static final String[] ModernVersions = {"TLSv1.2", "TLSv1.3"};
  private static final String[] LegacyVersions = {"TLSv1", "TLSv1.1"};

  private TLSFixture fixture;

  @BeforeClass
  public void setUp() throws Exception {
    fixture = new TLSFixture();
  }

  @DataProvider
  public Object[][] twoCases() {
    return new Object[][]{{0}, {1}};
  }

  @Test(dataProvider = "twoCases")
  public void repositoryServerReusesEstablishedTlsConnection(int index) throws Exception {
    InetSocketAddress address;
    try (ServerSocket reserved = TLSFixture.listen()) {
      address = (InetSocketAddress) reserved.getLocalSocketAddress();
    }
    var instrumenter = new ThreadSafeCountingInstrumenter();
    var serverConfig = new HTTPServerConfiguration()
        .withListener(new HTTPListenerConfiguration(address.getAddress(), address.getPort(), fixture.leaf, fixture.key))
        .withInstrumenter(instrumenter)
        .withLoggerFactory(new SystemOutLoggerFactory())
        .withHandler((request, response) -> response.getOutputStream().write(new byte[]{'o', 'k'}));
    var config = fixture.configuration().withTlsProtocols(ModernVersions[index]).withMaxConnections(1);
    try (HTTPServer server = new HTTPServer().withConfiguration(serverConfig).start();
         HTTPClient client = new HTTPClient(config)) {
      config.withTlsProtocols(LegacyVersions[index]);
      String url = "https://localhost:" + address.getPort();
      try (var response = client.get(url)) {
        assertEquals(response.bodyAsString(), "ok");
      }
      try (var response = client.getAsync(url).get(5, TimeUnit.SECONDS)) {
        assertEquals(response.bodyAsString(), "ok");
      }
      assertEquals(instrumenter.getAcceptedConnections(), 1L);
    }
  }

  @Test(dataProvider = "twoCases")
  public void checksCertificateTrustAndHostname(int index) throws Exception {
    try (ServerSocket server = TLSFixture.listen()) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, "TLSv1.3")) {
          socket.startHandshake();
        } catch (java.io.IOException expected) {
          // A client that rejects the certificate may close before sending a TLS alert.
        }
        return null;
      });
      var configuration = index == 0 ? new HTTPClientConfiguration() : fixture.configuration();
      String url = index == 0 ? TLSFixture.url(server) : "https://127.0.0.1:" + server.getLocalPort();
      try (HTTPClient client = new HTTPClient(configuration)) {
        SSLHandshakeException failure = expectThrows(SSLHandshakeException.class, () -> client.get(url));
        assertTrue(failure.getMessage().contains(index == 0 ? "PKIX" : "subject alternative"), failure.toString());
      }
      peer.get(5, TimeUnit.SECONDS);
    }
  }

  @Test
  public void stalledHandshakeReleasesPoolSlot() throws Exception {
    var configuration = fixture.configuration().withMaxConnections(1).withTlsHandshakeTimeout(Duration.ofMillis(200));
    try (ServerSocket server = TLSFixture.listen(); HTTPClient client = new HTTPClient(configuration)) {
      var peer = TLSFixture.start(() -> {
        for (int i = 0; i < 2; i++) {
          try (Socket socket = server.accept()) {
            socket.setSoTimeout(4_000);
            assertTrue(socket.getInputStream().readAllBytes().length > 0);
          }
        }
        return null;
      });
      for (int i = 0; i < 2; i++) {
        assertThrows(SocketTimeoutException.class, () -> client.get(TLSFixture.url(server)));
      }
      peer.get(5, TimeUnit.SECONDS);
    }
  }

  @Test
  public void handshakeDeadlineAlsoCancelsDelegatedTrustTask() throws Exception {
    CountDownLatch interrupted = new CountDownLatch(1);
    X509TrustManager blockingTrust = new X509TrustManager() {
      @Override
      public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        throw new CertificateException("Client authentication is not used by this fixture");
      }

      @Override
      public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try {
          Thread.sleep(Duration.ofSeconds(15));
          throw new CertificateException("Expected cancellation of the trust task");
        } catch (InterruptedException e) {
          interrupted.countDown();
          throw new CertificateException("Trust task interrupted", e);
        }
      }

      @Override
      public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
      }
    };
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[]{blockingTrust}, null);
    var config = fixture.configuration().withSSLContext(context).withTlsHandshakeTimeout(Duration.ofSeconds(2));
    try (ServerSocket server = TLSFixture.listen(); HTTPClient client = new HTTPClient(config)) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, "TLSv1.3")) {
          assertThrows(java.io.IOException.class, socket::startHandshake);
        }
        return null;
      });
      assertThrows(SocketTimeoutException.class, () -> client.get(TLSFixture.url(server)));
      assertTrue(interrupted.await(5, TimeUnit.SECONDS));
      peer.get(5, TimeUnit.SECONDS);
    }
  }

  @Test
  public void readDeadlineAppliesAfterTlsHandshake() throws Exception {
    var config = fixture.configuration().withReadTimeout(Duration.ofMillis(200));
    try (ServerSocket server = TLSFixture.listen(); HTTPClient client = new HTTPClient(config)) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, "TLSv1.3")) {
          raw.setSoTimeout(5_000);
          socket.startHandshake();
          TLSFixture.readHeaders(socket.getInputStream());
          while (raw.getInputStream().read() != -1) {
            // Wait for the client to discard the socket after the timeout.
          }
        }
        return null;
      });
      assertThrows(SocketTimeoutException.class, () -> client.get(TLSFixture.url(server)));
      peer.get(5, TimeUnit.SECONDS);
    }
  }

  @Test
  public void exchangesMultipleRecordsThroughFragmentedTcpWrites() throws Exception {
    byte[] body = new byte[128 * 1024];
    Arrays.fill(body, (byte) 'a');
    try (ServerSocket server = TLSFixture.listen(); ServerSocket relay = TLSFixture.listen()) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, "TLSv1.3")) {
          socket.startHandshake();
          TLSFixture.readHeaders(socket.getInputStream());
          assertEquals(socket.getInputStream().readNBytes(body.length), body);
          socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length +
                                          "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
          socket.getOutputStream().write(body);
          assertEquals(socket.getInputStream().read(), -1);
        }
        return null;
      });
      var tunnel = TLSFixture.start(() -> {
        try (Socket downstream = relay.accept(); Socket upstream = new Socket(TLSFixture.Loopback, server.getLocalPort())) {
          downstream.setTcpNoDelay(true);
          upstream.setTcpNoDelay(true);
          var request = TLSFixture.start(() -> {
            fragment(downstream.getInputStream(), upstream.getOutputStream());
            upstream.shutdownOutput();
            return null;
          });
          fragment(upstream.getInputStream(), downstream.getOutputStream());
          request.get(5, TimeUnit.SECONDS);
        }
        return null;
      });
      try (HTTPClient client = new HTTPClient(fixture.configuration());
           var response = client.post(TLSFixture.url(relay)).body(body).execute()) {
        assertEquals(response.bodyAsString(), new String(body, StandardCharsets.US_ASCII));
      }
      peer.get(5, TimeUnit.SECONDS);
      tunnel.get(5, TimeUnit.SECONDS);
    }
  }

  @Test(dataProvider = "twoCases")
  public void verifiesCloseNotifyOnEofDelimitedResponses(int index) throws Exception {
    boolean graceful = index == 0;
    try (ServerSocket server = TLSFixture.listen(); HTTPClient client = new HTTPClient(fixture.configuration())) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, "TLSv1.2")) {
          var options = socket.getSSLParameters();
          options.setApplicationProtocols(new String[]{"http/1.1"});
          socket.setSSLParameters(options);
          socket.startHandshake();
          assertEquals(socket.getApplicationProtocol(), "http/1.1");
          TLSFixture.readHeaders(socket.getInputStream());
          socket.getOutputStream().write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntls-body".getBytes(StandardCharsets.US_ASCII));
          if (graceful) {
            socket.shutdownOutput();
            assertEquals(socket.getInputStream().read(), -1);
          } else {
            raw.shutdownOutput();
          }
        }
        return null;
      });
      try (var response = client.get(TLSFixture.url(server))) {
        if (graceful) {
          assertEquals(response.bodyAsString(), "tls-body");
        } else {
          assertThrows(SSLException.class, response::bodyAsString);
        }
      }
      peer.get(5, TimeUnit.SECONDS);
    }
  }

  @Test(dataProvider = "twoCases")
  public void explicitLegacyVersionFailsWithStandardPolicy(int index) throws Exception {
    Stage3LegacyTLS.exchange(LegacyVersions[index], fixture, false);
  }

  @Test(dataProvider = "twoCases")
  public void explicitLegacyVersionWorksWithIsolatedCompatiblePolicy(int index) throws Exception {
    String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    // The test and library classes can come from the module path in the parent JVM.
    String classpath = String.join(File.pathSeparator, classpathEntry(Stage3LegacyTLS.class),
                                   classpathEntry(HTTPClient.class), classpathEntry(Assert.class));
    Process process = new ProcessBuilder(java, "-cp", classpath, Stage3LegacyTLS.class.getName(), LegacyVersions[index])
        .redirectErrorStream(true).start();
    try {
      assertTrue(process.waitFor(30, TimeUnit.SECONDS), "Legacy TLS test JVM timed out");
      assertEquals(process.exitValue(), 0, new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    } finally {
      process.destroyForcibly();
    }
  }

  private static String classpathEntry(Class<?> type) throws java.net.URISyntaxException {
    return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
  }

  private static void fragment(InputStream input, OutputStream output) throws Exception {
    byte[] bytes = new byte[1024];
    int firstBytes = 512;
    for (int count; (count = input.read(bytes)) != -1; ) {
      int offset = 0;
      while (offset < count) {
        int size = Math.min(count - offset, firstBytes > 0 ? 13 : 257);
        output.write(bytes, offset, size);
        offset += size;
        if (firstBytes > 0) {
          firstBytes -= size;
          Thread.sleep(1);
        }
      }
    }
  }
}
