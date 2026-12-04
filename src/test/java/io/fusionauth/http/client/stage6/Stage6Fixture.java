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

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;

import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.security.SecurityTools;
import io.fusionauth.http.server.HTTPHandler;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;

import static org.testng.Assert.assertEquals;

final class Stage6Fixture {
  static final String Local = "127.0.0.1";

  private Stage6Fixture() {
  }

  static ServerSocket listen() throws IOException {
    return new ServerSocket(0, 10, InetAddress.getByName(Local));
  }

  static Socket accept(ServerSocket server) throws IOException {
    server.setSoTimeout(8_000);
    Socket socket = server.accept();
    socket.setSoTimeout(8_000);
    return socket;
  }

  static String url(ServerSocket server) {
    return "http://" + Local + ":" + server.getLocalPort() + "/";
  }

  static void raw(Socket socket, String wire) throws IOException {
    socket.getOutputStream().write(wire.getBytes(StandardCharsets.US_ASCII));
  }

  static void ok(Socket socket) throws IOException {
    raw(socket, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  }

  static String request(Socket socket) throws IOException {
    InputStream input = socket.getInputStream();
    String line = line(input);
    Map<String, String> fields = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    for (String field; !(field = line(input)).isEmpty(); ) {
      int colon = field.indexOf(':');
      fields.put(field.substring(0, colon), field.substring(colon + 1).trim());
    }
    int length = Integer.parseInt(fields.getOrDefault("Content-Length", "0"));
    assertEquals(input.readNBytes(length).length, length);
    return line;
  }

  static <T> FutureTask<T> peer(Callable<T> work) {
    var future = new FutureTask<>(work);
    Thread.startVirtualThread(future);
    return future;
  }

  static void verify(FutureTask<?> peer) throws Exception {
    peer.get(10, TimeUnit.SECONDS);
  }

  static Listener origin(boolean tls, HTTPHandler handler, UnaryOperator<HTTPServerConfiguration> tune) throws Exception {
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
    var config = tune.apply(new HTTPServerConfiguration().withLoggerFactory(new SystemOutLoggerFactory())
        .withListener(listener).withHandler(handler));
    return new Listener(new HTTPServer().withConfiguration(config).start(), address.getPort(), tls, trust);
  }

  private static String line(InputStream input) throws IOException {
    var result = new StringBuilder();
    for (int ch; (ch = input.read()) != -1; ) {
      if (ch == '\r') {
        assertEquals(input.read(), (int) '\n');
        return result.toString();
      }
      result.append((char) ch);
    }
    throw new EOFException("Incomplete test request");
  }

  private static String pem(String filename) throws IOException {
    try (InputStream input = Stage6Fixture.class.getResourceAsStream("/io/fusionauth/http/client/stage3/" + filename)) {
      if (input == null) {
        throw new IOException("Missing TLS fixture " + filename);
      }
      return new String(input.readAllBytes(), StandardCharsets.US_ASCII);
    }
  }

  record Listener(HTTPServer server, int port, boolean tls, SSLContext trust) implements AutoCloseable {
    @Override
    public void close() {
      server.close();
    }

    String url() {
      return (tls ? "https://localhost" : "http://" + Local) + ":" + port + "/";
    }
  }
}
