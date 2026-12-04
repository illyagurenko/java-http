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
package io.fusionauth.http.client.stage1;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.HTTPRequestBuilder;
import io.fusionauth.http.client.HTTPResponse;
import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class Stage1ClientIntegrationTest {
  private static final InetAddress Loopback = new InetSocketAddress("127.0.0.1", 0).getAddress();

  private static final String[][] MalformedBodies = {
        {"Content-Length: 5\r\n\r\nabc"},
        {"Transfer-Encoding: chunked\r\n\r\n3\r\nab"},
        {"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"},
        {"Transfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: yes\r\n"},
        {"Transfer-Encoding: chunked\r\n\r\n1;illegal=\"unterminated\r\na\r\n0\r\n\r\n"},
        {"Transfer-Encoding: chunked\r\n\r\n1\r\na!\r\n0\r\n\r\n"},
        {"Transfer-Encoding: chunked\r\n\r\n1;" + "a".repeat(8192) + "\r\n"},
        {"Transfer-Encoding: chunked\r\n\r\n0\r\n" + ("X: " + "a".repeat(4000) + "\r\n").repeat(17) + "\r\n"}
  };

  private static final String[][] MalformedHeads = {
        {"HTTP/1.1 101 Switching Protocols\r\n\r\n"},
        {"HTTP/1.1 099 Invalid\r\n\r\n"},
        {"HTTP/1.1 OK\r\n\r\n"},
        {"HTTP/1.1 200 OK\n\n"},
        {"HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\n folded\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"},
        {"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"},
        {"HTTP/1.1 200 " + "a".repeat(8192) + "\r\n\r\n"},
        {"HTTP/1.1 200 OK\r\n" + ("X: " + "a".repeat(4000) + "\r\n").repeat(17) + "\r\n"},
        {"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(17)}
  };

  @DataProvider
  public Object[][] malformedBodies() {
    return Stage1ClientUnitTest.indices(MalformedBodies.length);
  }

  @DataProvider
  public Object[][] malformedHeads() {
    return Stage1ClientUnitTest.indices(MalformedHeads.length);
  }

  @Test
  public void allMethodsAgainstRepositoryServer() throws Exception {
    int port;
    try (ServerSocket socket = listener()) {
      port = socket.getLocalPort();
    }
    HTTPServerConfiguration config = new HTTPServerConfiguration()
        .withListener(new HTTPListenerConfiguration(Loopback, port))
        .withLoggerFactory(new SystemOutLoggerFactory())
        .withHandler((request, response) -> {
          response.addHeader("X-Method", request.getMethod().name());
          response.addHeader("X-Query", request.getParameter("word"));
          response.addHeader("X-Path", request.getPath());
          byte[] payload = request.getInputStream().readAllBytes();
          response.addHeader("X-Size", Integer.toString(payload.length));
          if (!request.getMethod().is(HTTPMethod.HEAD)) {
            response.getOutputStream().write(payload.length == 0 ? new byte[]{'o', 'k'} : payload);
          }
        });

    try (HTTPServer server = new HTTPServer().withConfiguration(config).start();
         HTTPClient client = new HTTPClient()) {
      String url = "http://127.0.0.1:" + port + "/resource?word=one%20two";
      try (HTTPResponse response = client.get(url)) {
        verifyServerResponse(response, HTTPMethod.GET, "", "ok");
      }
      byte[] patch = "patch".getBytes(StandardCharsets.UTF_8);
      List<HTTPRequestBuilder> requests = List.of(client.post(url).body("текст"), client.put(url).body("put"),
          client.patch(url).body(patch), client.delete(url), client.head(url), client.options(url));
      patch[0] = 'X';
      List<HTTPMethod> methods = List.of(HTTPMethod.POST, HTTPMethod.PUT, HTTPMethod.PATCH, HTTPMethod.DELETE,
                                       HTTPMethod.HEAD, HTTPMethod.OPTIONS);
      List<String> payloads = List.of("текст", "put", "patch", "", "", "");
      for (int i = 0; i < methods.size(); i++) {
        try (HTTPResponse response = requests.get(i).execute()) {
          String payload = payloads.get(i);
          String expected = methods.get(i).is(HTTPMethod.HEAD) ? "" : payload.isEmpty() ? "ok" : payload;
          verifyServerResponse(response, methods.get(i), payload, expected);
        }
      }
    }
  }

  @Test
  public void closesConnectionWhenResponseOrClientIsClosed() throws Exception {
    for (boolean closeClient : List.of(false, true)) {
      exchange((socket, request) -> {
        send(socket, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
        assertEquals(socket.getInputStream().read(), -1);
      }, url -> {
        try (HTTPClient client = new HTTPClient();
             HTTPResponse response = client.get(url)) {
          assertEquals(response.statusCode(), 200);
          if (closeClient) {
            client.close();
          } else {
            response.close();
            response.close();
          }
          expectThrows(IOException.class, response::bodyAsString);
        }
      });
    }
  }

  @Test
  public void configurationSnapshotAndBufferLimits() throws Exception {
    HTTPClientConfiguration configuration = new HTTPClientConfiguration().withMaxBufferedBodyBytes(4);
    try (HTTPClient client = new HTTPClient(configuration)) {
      configuration.withMaxBufferedBodyBytes(0);
      exchange(response("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n1234"), url -> {
        try (HTTPResponse response = client.get(url)) {
          assertEquals(response.bodyAsString(), "1234");
        }
      });
      for (String oversized : List.of("Content-Length: 5\r\n\r\n12345", "\r\n12345",
                                      "Transfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n")) {
        exchange(response("HTTP/1.1 200 OK\r\n" + oversized), url -> {
          try (HTTPResponse response = client.get(url)) {
            expectThrows(IOException.class, response::bodyAsString);
          }
        });
      }
    }
  }

  @Test
  public void ipv6RequestTarget() throws Exception {
    InetAddress ipv6 = InetAddress.getByName("::1");
    try (ServerSocket server = new ServerSocket(0, 1, ipv6)) {
      int port = server.getLocalPort();
      exchange(server, "http://[::1]:" + port, (socket, request) -> {
        assertTrue(request.startsWith("GET /?q=a%2Fb HTTP/1.1\r\n"));
        assertTrue(request.contains("\r\nHost: [::1]:" + port + "\r\n"));
        send(socket, "HTTP/1.1 204 No Content\r\n\r\n");
      }, url -> {
        try (HTTPClient client = new HTTPClient();
             HTTPResponse response = client.get(url + "?q=a%2Fb#ignored")) {
          assertEquals(response.bodyAsString(), "");
        }
      });
    }
  }

  @Test
  public void handlesInformationalChunkedAndRepeatedFields() throws Exception {
    exchange((socket, request) -> {
      assertTrue(request.contains("\r\nX-Client: one\r\nX-Client: two\r\nX-`Tag: yes\r\n"));
      for (String part : List.of("HTTP/1.1 100 Continue\r", "\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 20",
          "0 OK\r\nX-Test: first\r\nx-test: second\r\nTransfer-Encoding: chunked\r\n\r\n",
          "3;extension=\"quoted value\"\r\na", "bc\r\n2\r\nde\r\n0\r", "\nX-Trailer: yes\r\n\r\n")) {
        send(socket, part);
      }
    }, url -> {
      try (HTTPClient client = new HTTPClient();
           HTTPResponse response = client.request(HTTPMethod.GET, url)
               .header("X-Client", "one").header("X-Client", "two").header("X-`Tag", "yes").execute()) {
        assertEquals(response.uri(), URI.create(url));
        assertEquals(response.statusCode(), 200);
        assertEquals(response.header("X-tESt").orElseThrow(), "first");
        assertEquals(response.headers().get("X-TEST"), List.of("first", "second"));
        expectThrows(UnsupportedOperationException.class, () -> response.headers().get("X-Test").clear());
        expectThrows(UnsupportedOperationException.class, () -> response.headers().clear());
        assertEquals(response.bodyAsString(), "abcde");
        expectThrows(IOException.class, response::bodyAsString);
      }
    });
  }

  @Test
  public void readsCharsetAndCloseDelimitedBodies() throws Exception {
    exchange(response("HTTP/1.1 404 Missing\r\nContent-Type: text/plain; Charset=\"ISO-8859-1\"\r\n\r\ncafé"),
        url -> {
          try (HTTPClient client = new HTTPClient();
               HTTPResponse response = client.get(url)) {
            assertEquals(response.statusCode(), 404);
            assertEquals(response.bodyAsString(), "café");
          }
        });
    exchange(response("HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\nContent-Length: 3\r\n\r\nabc"), url -> {
      try (HTTPClient client = new HTTPClient();
           HTTPResponse response = client.get(url)) {
        assertEquals(response.bodyAsString(), "abc");
      }
    });
    exchange(response("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=not-a-charset\r\nContent-Length: 1\r\n\r\na"), url -> {
      try (HTTPClient client = new HTTPClient();
           HTTPResponse response = client.get(url)) {
        expectThrows(IOException.class, response::bodyAsString);
      }
    });
  }

  @Test
  public void readTimeoutBeforeHeaders() throws Exception {
    exchange((socket, request) -> assertEquals(socket.getInputStream().read(), -1), url -> {
      try (HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withReadTimeout(Duration.ofMillis(200)))) {
        expectThrows(SocketTimeoutException.class, () -> client.get(url));
      }
    });
  }

  @Test(dataProvider = "malformedBodies")
  public void rejectsMalformedBody(int index) throws Exception {
    exchange(response("HTTP/1.1 200 OK\r\n" + MalformedBodies[index][0]), url -> {
      try (HTTPClient client = new HTTPClient();
           HTTPResponse response = client.get(url)) {
        expectThrows(IOException.class, response::bodyAsString);
      }
    });
  }

  @Test(dataProvider = "malformedHeads")
  public void rejectsMalformedResponse(int index) throws Exception {
    exchange(response(MalformedHeads[index][0]), url -> {
      try (HTTPClient client = new HTTPClient()) {
        expectThrows(ProtocolException.class, () -> client.get(url));
      }
    });
  }

  @Test
  public void skipsBodiesForHeadAndBodylessStatuses() throws Exception {
    for (String wire : List.of("HTTP/1.1 204 No Content\r\n\r\n", "HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\n\r\n",
                              "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n")) {
      exchange((socket, request) -> {
        send(socket, wire);
        assertEquals(socket.getInputStream().read(), -1);
      }, url -> {
        try (HTTPClient client = new HTTPClient();
             HTTPResponse response = wire.contains("200 OK") ? client.head(url).execute() : client.get(url)) {
          assertEquals(response.bodyAsString(), "");
        }
      });
    }
  }

  private static void exchange(Peer peer, ClientScenario scenario) throws Exception {
    try (ServerSocket server = listener()) {
      exchange(server, "http://127.0.0.1:" + server.getLocalPort(), peer, scenario);
    }
  }

  private static void exchange(ServerSocket server, String url, Peer peer, ClientScenario scenario) throws Exception {
    server.setSoTimeout(4000);
    FutureTask<Void> task = new FutureTask<>(() -> {
      try (Socket socket = server.accept()) {
        socket.setSoTimeout(4000);
        BufferedInputStream input = new BufferedInputStream(socket.getInputStream());
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int tail = 0;
        while (tail != 0x0d0a0d0a) {
          int next = input.read();
          if (next == -1 || header.size() >= 8192) {
            throw new IOException("Incomplete test request");
          }
          header.write(next);
          tail = (tail << 8) | next;
        }
        peer.handle(socket, header.toString(StandardCharsets.ISO_8859_1));
      }
      return null;
    });
    Thread.ofPlatform().daemon().start(task);
    scenario.run(url);
    try {
      task.get(5, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      throw new AssertionError("Loopback peer failed", e.getCause());
    }
  }

  private static ServerSocket listener() throws IOException {
    return new ServerSocket(0, 1, Loopback);
  }

  private static Peer response(String wire) {
    return (socket, request) -> send(socket, wire);
  }

  private static void send(Socket socket, String wire) throws IOException {
    socket.getOutputStream().write(wire.getBytes(StandardCharsets.ISO_8859_1));
    socket.getOutputStream().flush();
  }

  private static void verifyServerResponse(HTTPResponse response, HTTPMethod method, String payload, String expected) throws IOException {
    assertEquals(response.statusCode(), 200);
    assertEquals(response.header("X-Method").orElseThrow(), method.name());
    assertEquals(response.header("X-Query").orElseThrow(), "one two");
    assertEquals(response.header("X-Path").orElseThrow(), "/resource");
    assertEquals(response.header("X-Size").orElseThrow(), Integer.toString(payload.getBytes(StandardCharsets.UTF_8).length));
    assertEquals(response.bodyAsString(), expected);
  }

  @FunctionalInterface
  private interface ClientScenario {
    void run(String url) throws Exception;
  }

  @FunctionalInterface
  private interface Peer {
    void handle(Socket socket, String request) throws Exception;
  }
}
