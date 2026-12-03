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

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.net.ProtocolException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.BasicAuthenticator;
import io.fusionauth.http.client.DigestAuthenticator;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.ProxyConfiguration;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static io.fusionauth.http.client.stage5.Stage5ClientUnitTest.basic;
import static io.fusionauth.http.client.stage5.Stage5ClientUnitTest.fields;
import static io.fusionauth.http.client.stage5.Stage5ClientUnitTest.hash;
import static io.fusionauth.http.client.stage5.Stage5Fixture.Local;
import static io.fusionauth.http.client.stage5.Stage5Fixture.accept;
import static io.fusionauth.http.client.stage5.Stage5Fixture.head;
import static io.fusionauth.http.client.stage5.Stage5Fixture.listen;
import static io.fusionauth.http.client.stage5.Stage5Fixture.origin;
import static io.fusionauth.http.client.stage5.Stage5Fixture.raw;
import static io.fusionauth.http.client.stage5.Stage5Fixture.reply;
import static io.fusionauth.http.client.stage5.Stage5Fixture.start;
import static io.fusionauth.http.client.stage5.Stage5Fixture.tunnel;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class Stage5ClientIntegrationTest {
  private static final String BasicChallenge = "Basic realm=\"test\", charset=UTF-8";
  private static final String DigestChallenge = "Digest realm=\"test\", nonce=\"test-nonce\", " +
      "algorithm=SHA-256, qop=\"auth\", opaque=\"quoted, opaque\"";
  private static final String ProxyAuth = "Proxy-Authorization";
  private static final String Auth = "Authorization";

  @DataProvider
  public Object[][] twoCases() {
    return new Object[][]{{0}, {1}};
  }

  @Test(dataProvider = "twoCases")
  public void originAcceptsCorrectCredentialsAndBoundsWrongPassword(int index) throws Exception {
    AtomicInteger hits = new AtomicInteger();
    String username = index == 0 ? "élise" : "user";
    try (var server = origin((request, response) -> {
      hits.incrementAndGet();
      assertEquals(new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8), "repeatable");
      String authorization = request.getHeader(Auth);
      boolean accepted = authorization != null && (index == 0 ?
          authorization.equals(basic(username + ":correct", StandardCharsets.UTF_8)) :
          validDigest(authorization, "POST", "/auth", "correct"));
      if (!accepted) {
        response.addHeader("WWW-Authenticate", index == 0 ? BasicChallenge : DigestChallenge);
      }
      reply(response, accepted ? 200 : 401, accepted ? "authenticated" : "denied");
    }, false);
         HTTPClient client = new HTTPClient(new HTTPClientConfiguration()
             .withAuthenticator(URI.create(server.url("/")), index == 0 ?
                 new BasicAuthenticator(username, "wrong".toCharArray()) : new DigestAuthenticator(username, "wrong".toCharArray())))) {
      var override = index == 0 ? new BasicAuthenticator(username, "correct".toCharArray()) :
          new DigestAuthenticator(username, "correct".toCharArray());
      try (var response = client.post(server.url("/auth")).authenticator(override).body("repeatable").executeAsync()
          .get(5, TimeUnit.SECONDS)) {
        assertEquals(response.statusCode(), 200);
        assertEquals(response.bodyAsString(), "authenticated");
      }
      try (var response = client.post(server.url("/auth")).body("repeatable").execute()) {
        assertEquals(response.statusCode(), 401);
        assertEquals(response.bodyAsString(), "denied");
      }
      assertEquals(hits.get(), 4);
      try (var response = client.post(server.url("/auth"))
          .body(new ByteArrayInputStream("repeatable".getBytes(StandardCharsets.UTF_8)), -1).execute()) {
        assertEquals(response.statusCode(), 401);
      }
      assertEquals(hits.get(), 5);
    }
  }

  @Test
  public void redirectsDoNotCarryRequestAuthenticatorAcrossOrigins() throws Exception {
    try (var destination = origin((request, response) -> {
      assertNull(request.getHeader(Auth));
      assertNull(request.getHeader(ProxyAuth));
      reply(response, 200, "destination");
    }, false);
         var first = origin((request, response) -> {
           assertEquals(request.getHeader(Auth), basic("u:p", StandardCharsets.ISO_8859_1));
           assertNull(request.getHeader(ProxyAuth));
           response.setHeader(Headers.Location, destination.url("/"));
           reply(response, 302, "");
         }, false);
         HTTPClient client = new HTTPClient();
         var response = client.request(HTTPMethod.GET, first.url("/")).header(ProxyAuth, "manually-set")
             .authenticator(new BasicAuthenticator("u", new char[]{'p'}).preemptive()).execute()) {
      assertEquals(response.bodyAsString(), "destination");
    }
  }

  @Test(dataProvider = "twoCases")
  public void forwardsAbsoluteUriWithPreemptiveBasicOrDigestAfter407(int index) throws Exception {
    String target = "http://target.invalid:8123/a%20b?p=1";
    try (var server = listen()) {
      var peer = start(() -> {
        if (index == 1) {
          try (Socket first = accept(server)) {
            var request = head(first.getInputStream());
            assertEquals(request.line(), "GET " + target + " HTTP/1.1");
            assertNull(request.headers().get(ProxyAuth));
            raw(first, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: " + DigestChallenge +
                "\r\nSet-Cookie: proxy=marked\r\nContent-Length: 4\r\n\r\nnope");
          }
        }
        try (Socket socket = accept(server)) {
          var request = head(socket.getInputStream());
          assertEquals(request.line(), "GET " + target + " HTTP/1.1");
          assertEquals(request.headers().get(Headers.Host), "target.invalid:8123");
          assertNull(request.headers().get(Auth));
          if (index == 0) {
            assertEquals(request.headers().get(ProxyAuth), basic("user:correct", StandardCharsets.ISO_8859_1));
          } else {
            assertTrue(validDigest(request.headers().get(ProxyAuth), "GET", target, "correct"));
          }
          raw(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
        }
        return null;
      });
      var proxy = new ProxyConfiguration(Local, server.getLocalPort());
      proxy = index == 0 ? proxy.withCredentials("user", "correct".toCharArray()) :
          proxy.withAuthenticator(new DigestAuthenticator("user", "correct".toCharArray()));
      try (HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withProxy(proxy));
           var response = client.get(target + "#not-on-wire")) {
        assertEquals(response.bodyAsString(), "ok");
        assertTrue(client.cookieStore().cookiesFor(URI.create(target)).isEmpty());
      }
      peer.get(8, TimeUnit.SECONDS);
    }
  }

  @Test
  public void retriesConnectAndKeepsCredentialsOnTheirOwnHop() throws Exception {
    try (var destination = origin((request, response) -> {
      assertNull(request.getHeader(ProxyAuth));
      assertEquals(request.getHeader(Auth), basic("origin:correct", StandardCharsets.ISO_8859_1));
      reply(response, 200, "secure");
    }, true);
         var proxyServer = listen()) {
      String authority = "localhost:" + destination.port();
      var peer = start(() -> {
        try (Socket socket = accept(proxyServer)) {
          var request = head(socket.getInputStream());
          assertEquals(request.line(), "CONNECT " + authority + " HTTP/1.1");
          assertEquals(request.headers().get(Headers.Host), authority);
          assertNull(request.headers().get(Auth));
          assertNull(request.headers().get(ProxyAuth));
          raw(socket, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: " + BasicChallenge +
              "\r\nContent-Length: 0\r\n\r\n");
          assertEquals(socket.getInputStream().read(), -1);
        }
        try (Socket socket = accept(proxyServer); Socket upstream = new Socket(Local, destination.port())) {
          var request = head(socket.getInputStream());
          assertEquals(request.line(), "CONNECT " + authority + " HTTP/1.1");
          assertEquals(request.headers().get(ProxyAuth), basic("proxy:correct", StandardCharsets.UTF_8));
          assertNull(request.headers().get(Auth));
          raw(socket, "HTTP/1.1 200 Connection Established\r\nContent-Length: 900\r\nTransfer-Encoding: chunked\r\n\r\n");
          tunnel(socket, upstream);
        }
        return null;
      });
      var proxy = new ProxyConfiguration(Local, proxyServer.getLocalPort())
          .withAuthenticator(new BasicAuthenticator("proxy", "correct".toCharArray()));
      var config = new HTTPClientConfiguration().withProxy(proxy).withSSLContext(destination.trust())
          .withAuthenticator(URI.create(destination.url("/")), new BasicAuthenticator("origin", "correct".toCharArray()).preemptive());
      try (HTTPClient client = new HTTPClient(config); var response = client.get(destination.url("/secure"))) {
        assertEquals(response.statusCode(), 200);
        assertEquals(response.bodyAsString(), "secure");
      }
      peer.get(8, TimeUnit.SECONDS);
    }
  }

  @Test
  public void returnsFinalConnect407BodyAndFreesThePoolSlot() throws Exception {
    try (var server = listen()) {
      var peer = start(() -> {
        for (int i = 0; i < 2; i++) {
          try (Socket socket = accept(server)) {
            assertEquals(head(socket.getInputStream()).line(), "CONNECT target.invalid:443 HTTP/1.1");
            raw(socket, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=test\r\n" +
                "Set-Cookie: proxy=marked\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nnope\r\n0\r\n\r\n");
            assertEquals(socket.getInputStream().read(), -1);
          }
        }
        return null;
      });
      var config = new HTTPClientConfiguration().withMaxConnections(1).withProxy(new ProxyConfiguration(Local, server.getLocalPort()));
      try (HTTPClient client = new HTTPClient(config)) {
        for (int i = 0; i < 2; i++) {
          try (var response = client.get("https://target.invalid/")) {
            assertEquals(response.statusCode(), 407);
            assertEquals(response.bodyAsString(), "nope");
          }
        }
        assertTrue(client.cookieStore().cookiesFor(URI.create("https://target.invalid/")).isEmpty());
      }
      peer.get(8, TimeUnit.SECONDS);
    }
  }

  @Test(dataProvider = "twoCases")
  public void usesSocksRemoteNameAndProtectsHttpOrTlsTraffic(int index) throws Exception {
    boolean tls = index == 1;
    try (var destination = origin((request, response) -> {
      assertNull(request.getHeader(ProxyAuth));
      reply(response, 200, tls ? "socks-tls" : "socks-http");
    }, tls);
         var proxyServer = listen()) {
      String remoteHost = tls ? "localhost" : "remote-name.invalid";
      var peer = start(() -> {
        try (Socket socket = accept(proxyServer)) {
          var input = new DataInputStream(socket.getInputStream());
          assertEquals(input.readNBytes(3), new byte[]{5, 1, (byte) (tls ? 2 : 0)});
          socket.getOutputStream().write(new byte[]{5, (byte) (tls ? 2 : 0)});
          if (tls) {
            assertEquals(input.readUnsignedByte(), 1);
            assertEquals(new String(input.readNBytes(input.readUnsignedByte()), StandardCharsets.UTF_8), "socks-user");
            assertEquals(new String(input.readNBytes(input.readUnsignedByte()), StandardCharsets.UTF_8), "socks-password");
            socket.getOutputStream().write(new byte[]{1, 0});
          }
          assertEquals(input.readNBytes(4), new byte[]{5, 1, 0, 3});
          assertEquals(new String(input.readNBytes(input.readUnsignedByte()), StandardCharsets.US_ASCII), remoteHost);
          assertEquals(input.readUnsignedShort(), destination.port());
          socket.getOutputStream().write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, 0, 0});
          try (Socket upstream = new Socket(Local, destination.port())) {
            tunnel(socket, upstream);
          }
        }
        return null;
      });
      var proxy = ProxyConfiguration.socks(Local, proxyServer.getLocalPort());
      var config = new HTTPClientConfiguration().withProxy(tls ? proxy.withCredentials("socks-user", "socks-password".toCharArray()) : proxy);
      if (tls) {
        config.withSSLContext(destination.trust());
      }
      String url = tls ? destination.url("/through-socks") : "http://" + remoteHost + ":" + destination.port() + "/through-socks";
      try (HTTPClient client = new HTTPClient(config); var response = client.get(url)) {
        assertEquals(response.bodyAsString(), tls ? "socks-tls" : "socks-http");
      }
      peer.get(8, TimeUnit.SECONDS);
    }
  }

  @Test(dataProvider = "twoCases")
  public void socksReleasesSocketOnAuthenticationFailureOrTimeout(int index) throws Exception {
    try (var server = listen()) {
      var peer = start(() -> {
        try (Socket socket = accept(server)) {
          var input = new DataInputStream(socket.getInputStream());
          assertEquals(input.readNBytes(3), new byte[]{5, 1, 2});
          if (index == 0) {
            socket.getOutputStream().write(new byte[]{5, 2});
            assertEquals(input.readNBytes(5), new byte[]{1, 1, 'u', 1, 'p'});
            socket.getOutputStream().write(new byte[]{1, 1});
          }
          assertEquals(input.read(), -1);
        }
        return null;
      });
      var config = new HTTPClientConfiguration().withReadTimeout(Duration.ofMillis(250))
          .withProxy(ProxyConfiguration.socks(Local, server.getLocalPort()).withCredentials("u", new char[]{'p'}));
      try (HTTPClient client = new HTTPClient(config)) {
        if (index == 0) {
          assertThrows(ProtocolException.class, () -> client.get("https://remote-name.invalid/"));
        } else {
          assertThrows(SocketTimeoutException.class, () -> client.get("http://remote-name.invalid/"));
        }
      }
      peer.get(8, TimeUnit.SECONDS);
    }
  }

  private static boolean validDigest(String authorization, String method, String target, String password) throws Exception {
    var values = fields(authorization);
    assertEquals(values.get("uri"), target);
    assertEquals(values.get("algorithm"), "SHA-256");
    assertEquals(values.get("opaque"), "quoted, opaque");
    assertEquals(values.get("qop"), "auth");
    assertEquals(values.get("nonce"), "test-nonce");
    assertEquals(values.get("nc"), "00000001");
    String ha1 = hash("SHA-256", "user:test:" + password);
    String ha2 = hash("SHA-256", method + ":" + target);
    return hash("SHA-256", ha1 + ":test-nonce:00000001:" + values.get("cnonce") + ":auth:" + ha2)
        .equals(values.get("response"));
  }
}
