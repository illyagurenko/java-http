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
package io.fusionauth.http.client.stage4;

import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.ContentEncodings;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.CookieStore;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.MultipartBodyBuilder;
import io.fusionauth.http.io.MultipartConfiguration;
import io.fusionauth.http.io.MultipartFileUploadPolicy;
import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.security.SecurityTools;
import io.fusionauth.http.server.HTTPHandler;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPResponse;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;
import io.fusionauth.http.server.ThreadSafeCountingInstrumenter;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class Stage4ClientIntegrationTest {
  private static final String[] Encodings = {ContentEncodings.Gzip, ContentEncodings.Deflate};
  private static final int LargeFileBytes = 40 * 1024 * 1024;

  @DataProvider
  public Object[][] twoCases() {
    return new Object[][]{{0}, {1}};
  }

  @Test
  public void redirectChainUpdatesCookiesAndEnforcesLimit() throws Exception {
    try (Listener listener = start((request, response) -> {
      switch (request.getPath()) {
        case "/start" -> {
          assertEquals(request.getMethod(), HTTPMethod.POST);
          assertEquals(request.getInputStream().readAllBytes(), new byte[]{1, 2, 3});
          response.addHeader(Headers.SetCookie, "session=one; Path=/; Max-Age=60");
          response.addHeader(Headers.SetCookie, "theme=dark; Path=/");
          redirect(response, 302, "./middle");
        }
        case "/middle" -> {
          assertEquals(request.getMethod(), HTTPMethod.GET);
          assertEquals(request.getCookie("session").getValue(), "one");
          assertEquals(request.getCookie("theme").getValue(), "dark");
          assertEquals(request.getInputStream().read(), -1);
          redirect(response, 303, "end");
        }
        case "/end" -> text(response, request.getCookie("session").getValue());
        default -> response.setStatus(404);
      }
    });
         HTTPClient client = new HTTPClient();
         HTTPClient limited = new HTTPClient(new HTTPClientConfiguration().withMaxRedirects(1).withMaxConnections(1));
         HTTPClient disabled = new HTTPClient(new HTTPClientConfiguration().withFollowRedirects(false))) {
      String url = listener.url("/start");
      try (var response = client.post(url).body(new byte[]{1, 2, 3}).executeAsync().get(5, TimeUnit.SECONDS)) {
        assertEquals(response.bodyAsString(), "one");
        assertEquals(response.uri().getPath(), "/end");
      }
      assertThrows(ProtocolException.class, () -> limited.post(url).body(new byte[]{1, 2, 3}).execute());
      try (var response = limited.get(listener.url("/end"))) {
        assertEquals(response.bodyAsString(), "one");
      }
      try (var response = disabled.post(url).body(new byte[]{1, 2, 3}).execute()) {
        assertEquals(response.statusCode(), 302);
      }
    }
  }

  @Test
  public void crossesOriginWithoutExplicitCredentialsAndDoesNotReplayStream() throws Exception {
    AtomicInteger hits = new AtomicInteger();
    try (Listener other = start((request, response) -> {
      hits.incrementAndGet();
      assertNull(request.getHeader("Authorization"));
      assertNull(request.getHeader(Headers.Cookie));
      assertEquals(request.getMethod(), HTTPMethod.POST);
      text(response, new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    });
         Listener first = start((request, response) -> {
           request.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
           redirect(response, 308, other.url("/target"));
         });
         HTTPClient client = new HTTPClient()) {
      try (var response = client.post(first.url("/start")).header("Authorization", "Bearer example")
          .header(Headers.Cookie, "explicit=1").body("repeatable").execute()) {
        assertEquals(response.bodyAsString(), "repeatable");
      }
      AtomicInteger closes = new AtomicInteger();
      var stream = new FilterInputStream(new ByteArrayInputStream(new byte[]{'x'})) {
        @Override
        public void close() throws IOException {
          closes.incrementAndGet();
          super.close();
        }
      };
      var request = client.post(first.url("/start")).body(stream, 1);
      try (var response = request.execute()) {
        assertEquals(response.statusCode(), 308);
      }
      assertThrows(IOException.class, request::execute);
      assertEquals(closes.get(), 1);
      assertEquals(hits.get(), 1);
    }
  }

  @Test
  public void leavesHttpsDowngradeToCaller() throws Exception {
    var certificate = SecurityTools.parseCertificate(stage3Pem("localhost.pem"));
    var key = SecurityTools.parsePrivateKey(stage3Pem("localhost-key.pem"));
    InetSocketAddress address = availableAddress();
    try (Listener destination = start((request, response) -> text(response, "unexpected"))) {
      var config = new HTTPServerConfiguration().withLoggerFactory(new SystemOutLoggerFactory())
          .withListener(new HTTPListenerConfiguration(address.getAddress(), address.getPort(), certificate, key))
          .withHandler((request, response) -> redirect(response, 302, destination.url("/downgrade")));
      try (HTTPServer server = new HTTPServer().withConfiguration(config).start();
           HTTPClient client = new HTTPClient(new HTTPClientConfiguration()
               .withSSLContext(SecurityTools.clientContext(certificate)));
           var response = client.get("https://localhost:" + address.getPort() + "/secure")) {
        assertEquals(response.statusCode(), 302);
        assertEquals(response.header(Headers.Location).orElseThrow(), destination.url("/downgrade"));
      }
    }
  }

  @Test
  public void persistsSendsAndExpiresCookiesAcrossClients() throws Exception {
    var store = new CookieStore();
    var configuration = new HTTPClientConfiguration().withCookieStore(store);
    try (Listener listener = start((request, response) -> {
      switch (request.getPath()) {
        case "/set" -> {
          response.addHeader(Headers.SetCookie, "brief=one; Path=/; Max-Age=2");
          response.addHeader(Headers.SetCookie, "private=two; Path=/private");
          text(response, "set");
        }
        case "/private/check" -> text(response, request.getCookie("private") == null ? "missing" : "private");
        default -> text(response, request.getCookie("brief") == null ? "gone" : request.getCookie("brief").getValue());
      }
    });
         HTTPClient first = new HTTPClient(configuration);
         HTTPClient second = new HTTPClient(configuration)) {
      try (var response = first.get(listener.url("/set"))) {
        assertEquals(response.bodyAsString(), "set");
      }
      try (var response = second.get(listener.url("/check"))) {
        assertEquals(response.bodyAsString(), "one");
      }
      try (var response = second.request(HTTPMethod.GET, listener.url("/check")).header(Headers.Cookie, "brief=manual").execute()) {
        assertEquals(response.bodyAsString(), "manual");
      }
      try (var response = second.get(listener.url("/private/check"))) {
        assertEquals(response.bodyAsString(), "private");
      }
      Thread.sleep(Duration.ofMillis(2100));
      try (var response = second.get(listener.url("/check"))) {
        assertEquals(response.bodyAsString(), "gone");
      }
    }
  }

  @Test(dataProvider = "twoCases")
  public void sendsAndDecodesCompressedBodies(int index) throws Exception {
    String encoding = Encodings[index];
    String payload = "Compression over HTTP. ".repeat(600);
    var counter = new ThreadSafeCountingInstrumenter();
    try (Listener listener = start((request, response) -> {
      assertEquals(request.getContentEncodings(), List.of(encoding));
      assertTrue(request.isChunked());
      assertEquals(new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8), payload);
      text(response, payload);
    }, settings -> settings.withInstrumenter(counter));
         HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withMaxConnections(1))) {
      for (int attempt = 0; attempt < 2; attempt++) {
        var request = client.post(listener.url("/compressed")).body(payload).compressBody(encoding);
        if (index == 1) {
          request.header(Headers.AcceptEncoding, encoding);
        }
        try (var response = request.execute()) {
          assertEquals(response.header(Headers.ContentEncoding).orElseThrow(), encoding);
          assertEquals(response.bodyAsString(), payload);
        }
      }
      assertEquals(counter.getAcceptedConnections(), 1L);
    }
  }

  @Test
  public void streamsKnownAndUnknownLargeBodies() throws Exception {
    Path source = Files.createTempFile("java-http-stage4-", ".bin");
    Path saved = Files.createTempFile("java-http-stage4-saved-", ".bin");
    try {
      Random random = new Random(40);
      byte[] block = new byte[8192];
      try (var output = Files.newOutputStream(source)) {
        for (int offset = 0; offset < LargeFileBytes; offset += block.length) {
          random.nextBytes(block);
          output.write(block);
        }
      }
      byte[] expected = digest(source);
      var counter = new ThreadSafeCountingInstrumenter();
      try (Listener listener = start((request, response) -> {
        assertEquals(request.isChunked(), request.getPath().equals("/unknown"));
        Path incoming = Files.createTempFile("java-http-stage4-incoming-", ".bin");
        try {
          try (var output = Files.newOutputStream(incoming)) {
            assertEquals(request.getInputStream().transferTo(output), (long) LargeFileBytes);
          }
          assertEquals(digest(incoming), expected);
          response.setHeader(Headers.ContentType, "application/octet-stream");
          response.setContentLength(LargeFileBytes);
          try (InputStream input = Files.newInputStream(incoming); var output = response.getOutputStream()) {
            input.transferTo(output);
          }
        } finally {
          Files.delete(incoming);
        }
      }, settings -> settings.withInstrumenter(counter).withMaxRequestBodySize(Map.of("*", 64 * 1024 * 1024)));
           HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withMaxBufferedBodyBytes(1024)
               .withMaxConnections(1))) {
        try (var response = client.post(listener.url("/known")).header(Headers.AcceptEncoding, "identity").body(source).execute()) {
          assertEquals(response.saveBody(saved), (long) LargeFileBytes);
        }
        assertEquals(digest(saved), expected);
        try (var response = client.post(listener.url("/unknown")).header(Headers.AcceptEncoding, "identity")
            .body(Files.newInputStream(source), -1).execute();
             var stream = response.bodyAsStream()) {
          assertEquals(digest(stream), expected);
        }
        assertEquals(counter.getAcceptedConnections(), 1L);
      }
    } finally {
      Files.deleteIfExists(source);
      Files.deleteIfExists(saved);
    }
  }

  @Test
  public void parsesMultipartTextAndFileOnRepositoryServer() throws Exception {
    Path directory = Files.createTempDirectory("java-http-stage4-multipart-");
    Path file = directory.resolve("upload.txt");
    try {
      Files.writeString(file, "bytes from disk", StandardCharsets.UTF_8);
      try (Listener listener = start((request, response) -> {
        assertEquals(request.getFormData().get("label"), List.of("value"));
        assertTrue(!request.getFormData().containsKey("late"));
        var received = request.getFiles().getFirst();
        try {
          assertEquals(received.getName(), "document");
          assertEquals(received.getContentType(), "text/plain");
          assertEquals(Files.readString(received.getFile()), "bytes from disk");
        } finally {
          Files.deleteIfExists(received.getFile());
        }
        text(response, "uploaded");
      }, settings -> settings.withMultipartConfiguration(
          new MultipartConfiguration().withFileUploadPolicy(MultipartFileUploadPolicy.Allow)));
           HTTPClient client = new HTTPClient()) {
        var form = new MultipartBodyBuilder().field("label", "value").file("document", file, "text/plain");
        var request = client.post(listener.url("/form")).multipart(form);
        form.field("late", "ignored by snapshot");
        try (var response = request.execute()) {
          assertEquals(response.bodyAsString(), "uploaded");
        }
      }
    } finally {
      Files.deleteIfExists(file);
      Files.deleteIfExists(directory);
    }
  }

  @Test
  public void failedSavePreservesDestinationAndReleasesPoolSlot() throws Exception {
    Path destination = Files.createTempFile("java-http-stage4-original-", ".txt");
    Path directory = Files.createTempDirectory("java-http-stage4-save-");
    try {
      destination = Files.move(destination, directory.resolve("target.txt"));
      Path target = destination;
      Files.writeString(target, "previous");
      try (Listener listener = start((request, response) -> {
        if (request.getPath().equals("/broken")) {
          response.setContentLength(10);
          response.setHeader(Headers.Connection, "close");
          try (var output = response.getOutputStream()) {
            output.write('x');
          }
        } else {
          text(response, "ok");
        }
      });
           HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withMaxConnections(1))) {
        try (var response = client.request(HTTPMethod.GET, listener.url("/broken"))
            .header(Headers.AcceptEncoding, "identity").execute()) {
          assertThrows(IOException.class, () -> response.saveBody(target));
        }
        assertEquals(Files.readString(target), "previous");
        try (var files = Files.list(directory)) {
          assertEquals(files.toList(), List.of(target));
        }
        try (var response = client.get(listener.url("/ok"))) {
          assertEquals(response.bodyAsString(), "ok");
        }
      }
    } finally {
      Files.deleteIfExists(destination);
      Files.deleteIfExists(directory);
    }
  }

  private static byte[] digest(Path file) throws Exception {
    try (InputStream input = Files.newInputStream(file)) {
      return digest(input);
    }
  }

  private static byte[] digest(InputStream input) throws Exception {
    var digest = MessageDigest.getInstance("SHA-256");
    new DigestInputStream(input, digest).transferTo(java.io.OutputStream.nullOutputStream());
    return digest.digest();
  }

  private static InetSocketAddress availableAddress() throws IOException {
    try (var socket = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))) {
      return (InetSocketAddress) socket.getLocalSocketAddress();
    }
  }

  private static void redirect(HTTPResponse response, int status, String location) {
    response.setStatus(status);
    response.setHeader(Headers.Location, location);
    response.setContentLength(0);
  }

  private static Listener start(HTTPHandler handler) throws IOException {
    return start(handler, UnaryOperator.identity());
  }

  private static Listener start(HTTPHandler handler, UnaryOperator<HTTPServerConfiguration> configure) throws IOException {
    InetSocketAddress address = availableAddress();
    var settings = configure.apply(new HTTPServerConfiguration().withHandler(handler)
        .withListener(new HTTPListenerConfiguration(address.getAddress(), address.getPort()))
        .withLoggerFactory(new SystemOutLoggerFactory()));
    return new Listener(new HTTPServer().withConfiguration(settings).start(), "http://127.0.0.1:" + address.getPort());
  }

  private static String stage3Pem(String name) throws IOException {
    try (InputStream input = Stage4ClientIntegrationTest.class.getResourceAsStream("/io/fusionauth/http/client/stage3/" + name)) {
      if (input == null) {
        throw new IOException("Missing TLS fixture " + name);
      }
      return new String(input.readAllBytes(), StandardCharsets.US_ASCII);
    }
  }

  private static void text(HTTPResponse response, String text) throws IOException {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    response.setHeader(Headers.ContentType, "text/plain; charset=UTF-8");
    response.setContentLength(bytes.length);
    try (var output = response.getOutputStream()) {
      output.write(bytes);
    }
  }

  private record Listener(HTTPServer server, String base) implements AutoCloseable {
    @Override
    public void close() {
      server.close();
    }

    String url(String path) {
      return base + path;
    }
  }
}
