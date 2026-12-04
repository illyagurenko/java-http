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
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.zip.GZIPOutputStream;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.AuthenticationChallenge;
import io.fusionauth.http.client.AuthenticationRequest;
import io.fusionauth.http.client.BasicAuthenticator;
import io.fusionauth.http.client.DigestAuthenticator;
import io.fusionauth.http.client.ProxyConfiguration;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.client.internal.stage2.Route;
import io.fusionauth.http.client.internal.stage4.RequestBody;
import io.fusionauth.http.client.internal.stage5.AuthExchange;
import io.fusionauth.http.client.internal.stage5.ChallengeParser;
import io.fusionauth.http.client.internal.stage5.ProxyHandler;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class Stage5ClientUnitTest {
  private static final URI Destination = URI.create("http://www.example.org/dir/index.html");
  private static final String Target = "/dir/index.html";

  @Test
  public void parsesMultipleChallengesAndQuotedDelimiters() {
    var challenges = ChallengeParser.parse(List.of(
        "Digest realm=\"a,b\\\"c\", nonce=\"n\", qop=\"auth,auth-int\", Bearer aBc_==, Basic realm=\"second\"",
        "Basic realm=third, CHARSET=UTF-8"));
    assertEquals(challenges.stream().map(AuthenticationChallenge::scheme).toList(), List.of("Digest", "Bearer", "Basic", "Basic"));
    assertEquals(challenges.getFirst().parameters(), Map.of("realm", "a,b\"c", "nonce", "n", "qop", "auth,auth-int"));
    assertEquals(challenges.getLast().parameters().get("CHARSET"), "UTF-8");
    assertThrows(UnsupportedOperationException.class, () -> challenges.getFirst().parameters().put("realm", "other"));
    assertEquals(ChallengeParser.parse(List.of("Digest realm=x, realm=y, Basic realm=z")).getFirst().scheme(), "Basic");
  }

  @Test
  public void basicHandlesCharsetPreemptiveModeAndCopiedPassword() {
    char[] password = "päss".toCharArray();
    var basic = new BasicAuthenticator("élise", password);
    password[0] = 'x';
    var request = emptyRequest();
    assertTrue(basic.authorize(request, List.of()).isEmpty());
    assertEquals(basic.preemptive().authorize(request, List.of()), Optional.of(basic("élise:päss", StandardCharsets.ISO_8859_1)));
    assertEquals(basic.authorize(request, List.of(new AuthenticationChallenge("Basic", Map.of("charset", "UTF-8")))),
        Optional.of(basic("élise:päss", StandardCharsets.UTF_8)));
    assertThrows(IllegalArgumentException.class, () -> new BasicAuthenticator("a:b", password));
    assertFalse(basic.toString().contains("élise"));
  }

  @Test
  public void digestMatchesRfc2617VectorAndIncrementsNonceCount() throws Exception {
    var digest = digest("Mufasa", "Circle Of Life", "0a4f113b");
    var challenge = new AuthenticationChallenge("Digest",
        Map.of("realm", "testrealm@host.com", "nonce", "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            "qop", "auth", "opaque", "5ccc069c403ebaf9f0171e9517f40e41"));
    var first = fields(digest.authorize(emptyRequest(), List.of(challenge)).orElseThrow());
    assertEquals(first.get("response"), "6629fae49393a05397450978507c4ef1");
    assertEquals(first.get("nc"), "00000001");
    assertEquals(first.get("opaque"), challenge.parameters().get("opaque"));
    assertEquals(fields(digest.authorize(emptyRequest(), List.of(challenge)).orElseThrow()).get("nc"), "00000002");
    var legacy = new AuthenticationChallenge("Digest", Map.of("realm", "r", "nonce", "n"));
    assertEquals(fields(digest.authorize(emptyRequest(), List.of(legacy)).orElseThrow()).get("response"),
        hash("MD5", hash("MD5", "Mufasa:r:Circle Of Life") + ":n:" + hash("MD5", "GET:" + Target)));
  }

  @Test
  public void digestUsesCompressedEntityAndStrongestSupportedSessionAlgorithm() throws Exception {
    var digest = digest("user", "secret", "fixed-cnonce");
    byte[] data = "entity before gzip".getBytes(StandardCharsets.UTF_8);
    var request = new ClientRequest(HTTPMethod.POST, Destination, List.of(), RequestBody.bytes(data), "gzip");
    var context = AuthExchange.context(request, Target, false);
    var md5 = new AuthenticationChallenge("Digest", Map.of("realm", "r", "nonce", "n", "qop", "auth"));
    var sha = new AuthenticationChallenge("Digest",
        Map.of("realm", "r", "nonce", "n", "qop", "auth-int", "algorithm", "SHA-512-256-sess"));
    var authorization = fields(digest.authorize(context, List.of(md5, sha)).orElseThrow());

    ByteArrayOutputStream wire = new ByteArrayOutputStream();
    try (var gzip = new GZIPOutputStream(wire)) {
      gzip.write(data);
    }
    String algorithm = "SHA-512/256";
    String entity = HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(wire.toByteArray()));
    String ha1 = hash(algorithm, hash(algorithm, "user:r:secret") + ":n:fixed-cnonce");
    String ha2 = hash(algorithm, "POST:" + Target + ":" + entity);
    assertEquals(authorization.get("algorithm"), "SHA-512-256-sess");
    assertEquals(authorization.get("qop"), "auth-int");
    assertEquals(authorization.get("response"), hash(algorithm, ha1 + ":n:00000001:fixed-cnonce:auth-int:" + ha2));

    var stream = RequestBody.stream(new ByteArrayInputStream(data), data.length);
    var oneShot = new ClientRequest(HTTPMethod.POST, Destination, List.of(), stream, null);
    assertTrue(digest.authorize(AuthExchange.context(oneShot, Target, false), List.of(sha)).isEmpty());
    assertTrue(stream.claim());
  }

  @Test
  public void nonceCountsAreUniqueAcrossThreads() {
    var digest = new DigestAuthenticator("user", "secret".toCharArray());
    var challenge = new AuthenticationChallenge("Digest", Map.of(
        "realm", "r", "nonce", "shared", "algorithm", "SHA-256", "qop", "auth"));
    Set<String> counts = IntStream.range(0, 32).parallel().mapToObj(index -> {
      try {
        return fields(digest.authorize(emptyRequest(), List.of(challenge)).orElseThrow()).get("nc");
      } catch (java.io.IOException e) {
        throw new AssertionError(e);
      }
    }).collect(Collectors.toSet());
    assertEquals(counts.size(), 32);
    assertTrue(counts.contains("00000020"));
  }

  @Test
  public void limitsRetriesAndRejectsSameStaleNonceOrOneShotReplay() throws Exception {
    var attempt = new AuthExchange(digest("user", "secret", "fixed"), emptyRequest());
    String first = "Digest realm=r, nonce=first, qop=auth, algorithm=SHA-256";
    String next = "Digest realm=r, nonce=second, qop=auth, algorithm=SHA-256, stale=true";
    attempt.start();
    assertFalse(attempt.retry(List.of(first), false));
    assertTrue(attempt.retry(List.of(first), true));
    assertFalse(attempt.retry(List.of(first + ", stale=true"), true));
    assertTrue(attempt.retry(List.of(next), true));
    assertEquals(fields(attempt.header()).get("nc"), "00000001");
    assertFalse(attempt.retry(List.of(next.replace("second", "third")), true));
    var basic = new AuthExchange(new BasicAuthenticator("user", "bad".toCharArray()), emptyRequest());
    assertTrue(basic.retry(List.of("Basic realm=r"), true));
    assertFalse(basic.retry(List.of("Basic realm=r"), true));
  }

  @Test
  public void proxyValidatesConfigurationAndKeysRoutesByProxyAndOrigin() throws Exception {
    var direct = getRoute(Destination, null);
    var forward = new ProxyConfiguration("127.0.0.1", 8080).withCredentials("user", "secret".toCharArray());
    var socks = ProxyConfiguration.socks("127.0.0.1", 8080);
    var throughHttp = getRoute(Destination, forward);
    assertNotEquals(direct, throughHttp);
    assertNotEquals(throughHttp, getRoute(Destination, socks));
    assertNotEquals(throughHttp, getRoute(URI.create("https://www.example.org/"), forward));
    assertTrue(ProxyHandler.forwardsHttp(throughHttp));
    assertFalse(ProxyHandler.forwardsHttp(getRoute(Destination, socks)));
    assertFalse(forward.toString().contains("secret"));
    assertThrows(IllegalArgumentException.class, () -> new ProxyConfiguration("proxy.example/path", 8080));
    assertThrows(IllegalArgumentException.class, () -> new ProxyConfiguration("proxy.example", 0));
    assertThrows(IllegalStateException.class, () -> socks.withAuthenticator(new DigestAuthenticator("u", new char[0])));
    assertThrows(IllegalArgumentException.class, () -> socks.withCredentials("u", new char[0]));

    URI uri = URI.create("http://target.invalid:8123/a%20b?p=1#fragment");
    var request = new ClientRequest(HTTPMethod.GET, uri, List.of(), null);
    var wire = new ByteArrayOutputStream();
    RequestWriter.write(request, ProxyHandler.absoluteTarget(uri, RequestWriter.originTarget(uri)), wire);
    assertEquals(wire.toString(StandardCharsets.US_ASCII),
        "GET http://target.invalid:8123/a%20b?p=1 HTTP/1.1\r\nHost: target.invalid:8123\r\n\r\n");

    URI defaultPort = URI.create("http://target.invalid:80/");
    wire.reset();
    RequestWriter.write(new ClientRequest(HTTPMethod.GET, defaultPort, List.of(), null),
        ProxyHandler.absoluteTarget(defaultPort, "/"), wire);
    assertTrue(wire.toString(StandardCharsets.US_ASCII).contains("\r\nHost: target.invalid:80\r\n"));
  }

  @Test
  public void connectHeadersDoNotReadBytesAgainAfterTunnelBoundary() throws Exception {
    var wire = new ByteArrayInputStream(("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection Established\r\n" +
        "Content-Length: 500\r\n\r\nnext").getBytes(StandardCharsets.US_ASCII));
    assertEquals(ResponseParser.readHead(wire).statusCode(), 200);
    assertEquals(new String(wire.readAllBytes(), StandardCharsets.US_ASCII), "next");
  }

  static String basic(String value, java.nio.charset.Charset charset) {
    return "Basic " + Base64.getEncoder().encodeToString(value.getBytes(charset));
  }

  static Map<String, String> fields(String authorization) {
    return ChallengeParser.parse(List.of(authorization)).getFirst().parameters();
  }

  static String hash(String algorithm, String text) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(text.getBytes(StandardCharsets.ISO_8859_1)));
  }

  private static DigestAuthenticator digest(String user, String password, String cnonce) throws Exception {
    var constructor = DigestAuthenticator.class.getDeclaredConstructor(String.class, char[].class, Supplier.class);
    constructor.setAccessible(true);
    return constructor.newInstance(user, password.toCharArray(), (Supplier<String>) () -> cnonce);
  }

  private static AuthenticationRequest emptyRequest() {
    return AuthExchange.context(new ClientRequest(HTTPMethod.GET, Destination, List.of(), null), Target, false);
  }

  private static Route getRoute(URI uri, ProxyConfiguration config) throws Exception {
    var snapshot = ProxyConfiguration.class.getDeclaredMethod("snapshot");
    snapshot.setAccessible(true);
    var method = Route.class.getDeclaredMethod("of", URI.class, snapshot.getReturnType());
    method.setAccessible(true);
    return (Route) method.invoke(null, uri, config == null ? null : snapshot.invoke(config));
  }
}
