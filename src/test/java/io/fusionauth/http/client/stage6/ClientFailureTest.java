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
package io.fusionauth.http.client.stage6;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.ProtocolException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.internal.stage2.ClientSettings;
import io.fusionauth.http.client.internal.stage2.Route;
import io.fusionauth.http.client.internal.stage2.Transport;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static io.fusionauth.http.client.stage6.Stage6Fixture.accept;
import static io.fusionauth.http.client.stage6.Stage6Fixture.listen;
import static io.fusionauth.http.client.stage6.Stage6Fixture.ok;
import static io.fusionauth.http.client.stage6.Stage6Fixture.peer;
import static io.fusionauth.http.client.stage6.Stage6Fixture.raw;
import static io.fusionauth.http.client.stage6.Stage6Fixture.request;
import static io.fusionauth.http.client.stage6.Stage6Fixture.url;
import static io.fusionauth.http.client.stage6.Stage6Fixture.verify;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class ClientFailureTest {
  private static final String Head = "HTTP/1.1 200 OK\r\n";
  private static final String Chunked = Head + "Transfer-Encoding: chunked\r\n\r\n";
  private static final Broken[] Cases = {
      new Broken("HTTP/1.1 2xx Broken\r\n\r\n", ProtocolException.class),
      new Broken(Head + "bad header\r\n\r\n", ProtocolException.class),
      new Broken(Head + "X-Bad: oh\nno\r\n\r\n", ProtocolException.class),
      new Broken("HTTP/1.1 200", EOFException.class),
      new Broken(Head + "X-Bad:", EOFException.class),
      new Broken(Head + "Content-Length: 9223372036854775808\r\n\r\n", ProtocolException.class),
      new Broken(Head + "Content-Length: 2, 3\r\n\r\n", ProtocolException.class),
      new Broken(Head + "Content-Length: -1\r\n\r\n", ProtocolException.class),
      new Broken(Head + "Content-Length: 5\r\n\r\nabc", EOFException.class),
      new Broken(Chunked + "z\r\n", ProtocolException.class),
      new Broken(Chunked + "3\r\nabc!\r\n0\r\n\r\n", ProtocolException.class),
      new Broken(Chunked + "3\r\nab", EOFException.class),
      new Broken(Chunked + "3\r\nabc\r\n0\r\nX-Trailer: unfinished", EOFException.class),
      new Broken(Head + "X-Large: " + "x".repeat(8192) + "\r\n\r\n", ProtocolException.class),
      new Broken(Head + ("X-Padding: " + "x".repeat(8000) + "\r\n").repeat(9) + "\r\n", ProtocolException.class),
      new Broken(Head + "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n", ProtocolException.class)
  };

  @DataProvider
  public Object[][] malformedResponses() {
    return java.util.stream.IntStream.range(0, Cases.length).mapToObj(index -> new Object[]{index}).toArray(Object[][]::new);
  }

  @DataProvider
  public Object[][] twoCases() {
    return new Object[][]{{0}, {1}};
  }

  @Test(dataProvider = "malformedResponses")
  public void malformedOrTruncatedResponseReleasesSlot(int index) throws Exception {
    Broken broken = Cases[index];
    try (var listener = listen(); var client = new HTTPClient(single())) {
      var server = peer(() -> {
        try (Socket socket = accept(listener)) {
          request(socket);
          try {
            raw(socket, broken.wire());
            socket.shutdownOutput();
          } catch (SocketException ignored) {
            // The client may close while the peer finishes writing an invalid response.
          }
        }
        try (Socket socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      assertThrows(broken.failure(), () -> read(client, url(listener)));
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }

  @Test(dataProvider = "twoCases")
  public void resetReleasesSlotBeforeOrAfterHeaders(int index) throws Exception {
    CountDownLatch headersRead = new CountDownLatch(1);
    try (var listener = listen(); var client = new HTTPClient(single())) {
      var server = peer(() -> {
        try (Socket socket = accept(listener)) {
          request(socket);
          if (index == 1) {
            raw(socket, Head + "Content-Length: 8\r\n\r\na");
            assertTrue(headersRead.await(5, TimeUnit.SECONDS));
          }
          socket.setSoLinger(true, 0);
        }
        try (Socket socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      if (index == 0) {
        assertThrows(SocketException.class, () -> client.get(url(listener)));
      } else {
        try (var response = client.get(url(listener))) {
          headersRead.countDown();
          assertThrows(SocketException.class, response::bodyAsString);
        }
      }
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }

  @Test
  public void stalledReadReleasesSlot() throws Exception {
    try (var listener = listen(); var client = new HTTPClient(single().withReadTimeout(Duration.ofMillis(230)))) {
      var server = peer(() -> {
        try (var socket = accept(listener)) {
          request(socket);
          assertEquals(socket.getInputStream().read(), -1);
        }
        try (var socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      assertThrows(SocketTimeoutException.class, () -> client.get(url(listener)));
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }

  @Test
  public void stalledWriteClosesSourceAndFreesSlot() throws Exception {
    CountDownLatch accepted = new CountDownLatch(1);
    CountDownLatch failed = new CountDownLatch(1);
    AtomicInteger closes = new AtomicInteger();
    var input = new InputStream() {
      @Override
      public int read() {
        return 0;
      }

      @Override
      public int read(byte[] bytes, int offset, int count) {
        Arrays.fill(bytes, offset, offset + count, (byte) 0);
        return count;
      }

      @Override
      public void close() {
        closes.incrementAndGet();
      }
    };
    try (var listener = listen(); var client = new HTTPClient(single().withWriteTimeout(Duration.ofMillis(200)))) {
      var server = peer(() -> {
        try (var socket = accept(listener)) {
          accepted.countDown();
          assertTrue(failed.await(8, TimeUnit.SECONDS));
        }
        try (var socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      try {
        var request = client.post(url(listener)).body(input, -1).executeAsync();
        assertTrue(accepted.await(5, TimeUnit.SECONDS));
        var error = expectThrows(java.util.concurrent.ExecutionException.class, () -> request.get(7, TimeUnit.SECONDS));
        assertTrue(error.getCause() instanceof SocketTimeoutException, error.toString());
      } finally {
        failed.countDown();
      }
      assertEquals(closes.get(), 1);
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }

  @Test
  public void handshakeTimeoutClosesTcpSocket() throws Exception {
    var config = single().withTlsHandshakeTimeout(Duration.ofMillis(230));
    try (var listener = listen(); var client = new HTTPClient(config)) {
      var server = peer(() -> {
        try (var socket = accept(listener)) {
          assertEquals(socket.getInputStream().read(), 22);
          assertTrue(socket.getInputStream().readAllBytes().length > 0);
        }
        return null;
      });
      assertThrows(SocketTimeoutException.class, () -> client.get(url(listener).replace("http:", "https:")));
      verify(server);
    }
  }

  @Test
  public void connectFailureClosesSlotAndPropagatesConfiguredDeadline() throws Exception {
    int port;
    try (var listener = listen()) {
      port = listener.getLocalPort();
    }
    try (var client = new HTTPClient(single())) {
      assertThrows(ConnectException.class, () -> client.get("http://127.0.0.1:" + port + "/"));
      try (var healthy = listen()) {
        var server = peer(() -> {
          try (var socket = accept(healthy)) {
            request(socket);
            ok(socket);
          }
          return null;
        });
        assertEquals(read(client, url(healthy)), "ok");
        verify(server);
      }
    }

    AtomicInteger connections = new AtomicInteger();
    AtomicInteger closes = new AtomicInteger();
    Supplier<Transport> transports = () -> new Transport() {
      @Override
      public void connect(Route route, ClientSettings settings) throws IOException {
        assertEquals(settings.connectTimeoutMillis(), 137);
        if (connections.incrementAndGet() == 1) {
          throw new SocketTimeoutException("controlled TCP connect deadline");
        }
      }

      @Override
      public InputStream input() {
        return new ByteArrayInputStream((Head + "Content-Length: 2\r\n\r\nok").getBytes(StandardCharsets.US_ASCII));
      }

      @Override
      public OutputStream output() {
        return OutputStream.nullOutputStream();
      }

      @Override
      public void close() {
        closes.incrementAndGet();
      }
    };
    var constructor = HTTPClient.class.getDeclaredConstructor(HTTPClientConfiguration.class, Supplier.class);
    constructor.setAccessible(true);
    try (var client = constructor.newInstance(single().withConnectTimeout(Duration.ofMillis(137)), transports)) {
      assertThrows(SocketTimeoutException.class, () -> client.get("http://example.test/"));
      assertEquals(read(client, "http://example.test/"), "ok");
    }
    assertEquals(closes.get(), 2);

    String isolatedTarget = System.getProperty("javaHttp.stage6.connectTimeoutUrl");
    if (isolatedTarget != null) {
      try (var client = new HTTPClient(single().withConnectTimeout(Duration.ofMillis(137)))) {
        assertThrows(SocketTimeoutException.class, () -> client.get(isolatedTarget));
      }
      System.out.println("TCP connect timeout verified against a silent address on an isolated network.");
    }
  }

  static HTTPClientConfiguration single() {
    return new HTTPClientConfiguration().withMaxConnections(1).withPoolAcquireTimeout(Duration.ofSeconds(2))
        .withReadTimeout(Duration.ofSeconds(4));
  }

  static String read(HTTPClient client, String endpoint) throws IOException {
    try (var response = client.get(endpoint)) {
      return response.bodyAsString();
    }
  }

  private record Broken(String wire, Class<? extends IOException> failure) {
  }
}
