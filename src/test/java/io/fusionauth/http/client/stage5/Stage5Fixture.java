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
package io.fusionauth.http.client.stage5;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;

import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.security.SecurityTools;
import io.fusionauth.http.server.HTTPHandler;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPResponse;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;

import static org.testng.Assert.assertEquals;

final class Stage5Fixture {
  static final String Local = "127.0.0.1";

  private Stage5Fixture() {
  }

  static ServerSocket listen() throws IOException {
    return new ServerSocket(0, 10, InetAddress.getByName(Local));
  }

  static Listener origin(HTTPHandler handler, boolean tls) throws Exception {
    InetSocketAddress address;
    try (ServerSocket socket = listen()) {
      address = (InetSocketAddress) socket.getLocalSocketAddress();
    }
    HTTPListenerConfiguration listener;
    SSLContext trust = null;
    if (tls) {
      var cert = SecurityTools.parseCertificate(pem("localhost.pem"));
      var key = SecurityTools.parsePrivateKey(pem("localhost-key.pem"));
      listener = new HTTPListenerConfiguration(address.getAddress(), address.getPort(), cert, key);
      trust = SecurityTools.clientContext(cert);
    } else {
      listener = new HTTPListenerConfiguration(address.getAddress(), address.getPort());
    }
    var config = new HTTPServerConfiguration().withLoggerFactory(new SystemOutLoggerFactory())
        .withListener(listener).withHandler(handler);
    return new Listener(new HTTPServer().withConfiguration(config).start(), address.getPort(), tls, trust);
  }

  static Socket accept(ServerSocket server) throws IOException {
    Socket socket = server.accept();
    socket.setSoTimeout(8_000);
    return socket;
  }

  static Head head(InputStream input) throws IOException {
    String line = line(input);
    Map<String, String> fields = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    for (String field; !(field = line(input)).isEmpty(); ) {
      int colon = field.indexOf(':');
      fields.put(field.substring(0, colon), field.substring(colon + 1).trim());
    }
    return new Head(line, fields);
  }

  static void raw(Socket socket, String text) throws IOException {
    socket.getOutputStream().write(text.getBytes(StandardCharsets.US_ASCII));
  }

  static void reply(HTTPResponse response, int status, String text) throws IOException {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.setContentLength(bytes.length);
    if (bytes.length > 0) {
      try (var output = response.getOutputStream()) {
        output.write(bytes);
      }
    }
  }

  static void tunnel(Socket downstream, Socket upstream) throws Exception {
    var fromOrigin = start(() -> {
      transfer(upstream, downstream);
      return null;
    });
    transfer(downstream, upstream);
    fromOrigin.get(8, TimeUnit.SECONDS);
  }

  static <T> FutureTask<T> start(Callable<T> work) {
    var future = new FutureTask<>(work);
    Thread.startVirtualThread(future);
    return future;
  }

  private static String line(InputStream input) throws IOException {
    StringBuilder line = new StringBuilder();
    for (int ch; (ch = input.read()) != -1; ) {
      if (ch == '\r') {
        assertEquals(input.read(), (int) '\n');
        return line.toString();
      }
      line.append((char) ch);
    }
    throw new EOFException("Incomplete test HTTP headers");
  }

  private static String pem(String name) throws IOException {
    try (InputStream input = Stage5Fixture.class.getResourceAsStream("/io/fusionauth/http/client/stage3/" + name)) {
      if (input == null) {
        throw new IOException("Missing TLS test resource " + name);
      }
      return new String(input.readAllBytes(), StandardCharsets.US_ASCII);
    }
  }

  private static void transfer(Socket from, Socket to) throws IOException {
    try {
      from.getInputStream().transferTo(to.getOutputStream());
      to.shutdownOutput();
    } catch (SocketException e) {
      if (!from.isClosed() && !to.isClosed()) {
        // Loopback peers can reset the socket while closing an already consumed response.
        if (!"Connection reset".equals(e.getMessage())) {
          throw e;
        }
      }
    }
  }

  record Head(String line, Map<String, String> headers) {
  }

  record Listener(HTTPServer server, int port, boolean tls, SSLContext trust) implements AutoCloseable {
    @Override
    public void close() {
      server.close();
    }

    String url(String path) {
      return (tls ? "https://localhost" : "http://" + Local) + ":" + port + path;
    }
  }
}
