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
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.net.ProtocolException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPOutputStream;

import io.fusionauth.http.Cookie;
import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.CookieStore;
import io.fusionauth.http.client.HTTPResponse;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.ResponseBody;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.client.internal.stage4.ChunkedResponse;
import io.fusionauth.http.client.internal.stage4.ContentCoding;
import io.fusionauth.http.client.internal.stage4.MultipartBody;
import io.fusionauth.http.client.internal.stage4.MultipartBody.Part;
import io.fusionauth.http.client.internal.stage4.RedirectHandler;
import io.fusionauth.http.client.internal.stage4.RequestBody;
import io.fusionauth.http.util.DateTools;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class Stage4ClientUnitTest {
  private static final URI Origin = URI.create("https://a.example.com/a/start");

  @DataProvider
  public Object[][] statuses() {
    return new Object[][]{{301}, {302}, {303}, {307}, {308}};
  }

  @Test(dataProvider = "statuses")
  public void redirectMethodBodyAndCrossOriginHeaders(int status) throws Exception {
    var body = RequestBody.bytes(new byte[]{1, 2});
    var initial = new ClientRequest(HTTPMethod.POST, Origin,
        List.of(Map.entry("Authorization", "secret"), Map.entry("Cookie", "manual=1"),
            Map.entry("Content-Type", "text/plain"), Map.entry("X-Example", "value")),
        body, "gzip");
    var redirects = new RedirectHandler(initial, 10);
    try (var response = redirect(status, "//other.example.com/next")) {
      var next = redirects.next(initial, response);
      assertEquals(next.uri(), URI.create("https://other.example.com/next"));
      assertFalse(next.headers().stream().anyMatch(field -> List.of("authorization", "cookie").contains(
          field.getKey().toLowerCase(java.util.Locale.ROOT))));
      if (status <= 303) {
        assertSame(next.method(), HTTPMethod.GET);
        assertNull(next.body());
        assertNull(next.compression());
        assertEquals(next.headers(), List.of(Map.entry("X-Example", "value")));
      } else {
        assertSame(next.method(), HTTPMethod.POST);
        assertSame(next.body(), body);
        assertEquals(next.compression(), "gzip");
      }
    }
  }

  @Test
  public void validatesRedirectTargetsReplayLimitAndLoops() throws Exception {
    var initial = new ClientRequest(HTTPMethod.HEAD, Origin, List.of(), null);
    var redirects = new RedirectHandler(initial, 2);
    try (var downgrade = redirect(303, "http://a.example.com/")) {
      assertNull(redirects.next(initial, downgrade));
    }
    try (var malformed = redirect(302, "/a/not a uri")) {
      assertNull(redirects.next(initial, malformed));
    }
    try (var changedQuery = redirect(303, "?page=2")) {
      var next = redirects.next(initial, changedQuery);
      assertSame(next.method(), HTTPMethod.HEAD);
      assertEquals(next.uri(), URI.create("https://a.example.com/a/start?page=2"));
      try (var back = redirect(308, "start")) {
        assertThrows(ProtocolException.class, () -> redirects.next(next, back));
      }
    }
    try (var target = redirect(307, "./end")) {
      assertThrows(ProtocolException.class, () -> new RedirectHandler(initial, 0).next(initial, target));
      var stream = RequestBody.stream(new ByteArrayInputStream(new byte[0]), 0);
      var put = new ClientRequest(HTTPMethod.PUT, Origin, List.of(), stream, null);
      assertNull(new RedirectHandler(put, 1).next(put, target));
    }
  }

  @Test
  public void cookieScopeExpirationReplacementAndSnapshots() throws Exception {
    var clock = new MutableClock();
    var constructor = CookieStore.class.getDeclaredConstructor(Clock.class);
    constructor.setAccessible(true);
    var store = constructor.newInstance(clock);
    var receive = CookieStore.class.getDeclaredMethod("receive", URI.class, List.class);
    receive.setAccessible(true);
    String past = DateTools.format(ZonedDateTime.ofInstant(clock.instant().minusSeconds(10), ZoneOffset.UTC));
    receive.invoke(store, Origin, List.of("id=old; Path=/", "id=new; Path=/", "b=2; Path=/",
        "id=narrow; Secure; Max-Age=3; Expires=" + past,
        "domain=\"shared\"; Domain=.example.com; Path=/", "bad=1; Domain=com",
        "foreign=1; Domain=example.net", "dead=1; Expires=" + past));
    assertEquals(headers(store, Origin), List.of("id=narrow", "id=new", "b=2", "domain=shared"));
    assertEquals(headers(store, URI.create("http://a.example.com/a/start")), List.of("id=new", "b=2", "domain=shared"));
    assertEquals(headers(store, URI.create("https://b.example.com/a/start")), List.of("domain=shared"));
    assertEquals(headers(store, URI.create("https://a.example.com/abc")), List.of("id=new", "b=2", "domain=shared"));
    store.cookiesFor(Origin).getFirst().value = "changed";
    assertEquals(headers(store, Origin).getFirst(), "id=narrow");
    clock.now = clock.now.plusSeconds(3);
    assertEquals(headers(store, Origin), List.of("id=new", "b=2", "domain=shared"));
    receive.invoke(store, Origin, List.of("id=deleted; Max-Age=0; Path=/"));
    assertEquals(headers(store, Origin), List.of("b=2", "domain=shared"));
    receive.invoke(store, URI.create("https://test.github.io/"), List.of("bad=1; Domain=github.io"));
    receive.invoke(store, URI.create("https://test.co.uk/"), List.of("bad=1; Domain=co.uk"));
    assertTrue(headers(store, URI.create("https://test.github.io/")).isEmpty());
    assertTrue(headers(store, URI.create("https://test.co.uk/")).isEmpty());
    store.clear();
    assertTrue(headers(store, Origin).isEmpty());
  }

  @Test
  public void checksNestedCodingCorruptionAndDecodedByteLimit() throws Exception {
    byte[] data = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".getBytes(StandardCharsets.US_ASCII);
    byte[] nested = deflate(gzip(data));
    try (var decoded = ContentCoding.decode(new ByteArrayInputStream(nested), List.of("gzip", "deflate"))) {
      assertEquals(decoded.readAllBytes(), data);
    }
    var release = new ArrayList<Boolean>();
    var limited = responseBody(gzip(data), "gzip", 25, release);
    assertThrows(IOException.class, () -> limited.readString(() -> StandardCharsets.UTF_8));
    assertEquals(release, List.of(false));
    byte[] corrupted = gzip(data);
    corrupted[corrupted.length - 8] ^= 1;
    release.clear();
    var broken = responseBody(corrupted, "gzip", 100, release);
    assertThrows(IOException.class, () -> broken.readString(() -> StandardCharsets.UTF_8));
    assertEquals(release, List.of(false));
    assertThrows(ProtocolException.class, () -> ContentCoding.decode(new ByteArrayInputStream(data), List.of("br")));
  }

  @Test
  public void validatesFramingBeforeSharedChunkDecoderAndLeavesNextMessageUnread() throws Exception {
    var wire = new ByteArrayInputStream("3; name=\"has space\"\r\nabc\r\n0\r\nX-Test: ok\r\n\r\nNEXT".getBytes(StandardCharsets.US_ASCII));
    assertEquals(new String(ChunkedResponse.decode(wire).readAllBytes(), StandardCharsets.US_ASCII), "abc");
    assertEquals(new String(wire.readAllBytes(), StandardCharsets.US_ASCII), "NEXT");
    for (String truncated : List.of("3\r\na", "3\r\nabc\r\n", "0\r\nX-Test: ok\r\n")) {
      var broken = ChunkedResponse.decode(new ByteArrayInputStream(truncated.getBytes(StandardCharsets.US_ASCII)));
      assertThrows(EOFException.class, broken::readAllBytes);
    }
  }

  @Test
  public void rejectsMissingChunkTerminatorAfterCompleteGzipMember() throws Exception {
    byte[] data = gzip(new byte[]{1, 2, 3});
    var wire = new ByteArrayOutputStream();
    wire.write(("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n" +
        Integer.toHexString(data.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
    wire.write(data);
    wire.write("\r\n".getBytes(StandardCharsets.US_ASCII));
    var release = new ArrayList<Boolean>();
    var body = ResponseParser.read(HTTPMethod.GET, new ByteArrayInputStream(wire.toByteArray()), release::add, 100).body();
    assertThrows(IOException.class, () -> body.readString(() -> StandardCharsets.UTF_8));
    assertEquals(release, List.of(false));
  }

  @Test
  public void requestLengthAndChunkOffsetsArePreserved() throws Exception {
    var data = new byte[]{9, 1, 2, 3, 9};
    var out = new ByteArrayOutputStream();
    var stream = RequestBody.stream(new ByteArrayInputStream(data, 1, 3), -1);
    ContentCoding.write(stream, stream.length(), null, out);
    assertEquals(ChunkedResponse.decode(new ByteArrayInputStream(out.toByteArray())).readAllBytes(), new byte[]{1, 2, 3});
    assertThrows(EOFException.class, () -> RequestBody.stream(new ByteArrayInputStream(data), 6).writeTo(out, 6));
    assertThrows(ProtocolException.class, () -> RequestBody.stream(new ByteArrayInputStream(data), 4).writeTo(out, 4));
    assertTrue(stream.claim());
    assertFalse(stream.claim());
  }

  @Test
  public void multipartWireUsesOrderedPartsAndEscapesMetadata() throws Exception {
    assertEquals(MultipartBody.parameter("a\"b\\é"), "a%22b%5C%C3%A9");
    assertThrows(IllegalArgumentException.class, () -> MultipartBody.parameter("invalid\r\n"));
    assertThrows(IllegalArgumentException.class, () -> MultipartBody.mediaType("text/plain\r\n"));
    var body = new MultipartBody(List.of(
        new Part("first", null, "text/plain; charset=UTF-8", RequestBody.bytes(new byte[0])),
        new Part("second", "a%22b", "application/octet-stream", RequestBody.bytes(new byte[]{'x'}))));
    var out = new ByteArrayOutputStream();
    body.writeTo(out, -1);
    String boundary = body.contentType().split("=", 2)[1];
    assertEquals(out.toString(StandardCharsets.US_ASCII),
        "--" + boundary + "\r\nContent-Disposition: form-data; name=\"first\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n\r\n" +
            "--" + boundary + "\r\nContent-Disposition: form-data; name=\"second\"; filename=\"a%22b\"\r\n" +
            "Content-Type: application/octet-stream\r\n\r\nx\r\n--" + boundary + "--\r\n");
  }

  private static byte[] deflate(byte[] bytes) throws IOException {
    var output = new ByteArrayOutputStream();
    try (var codec = new DeflaterOutputStream(output)) {
      codec.write(bytes);
    }
    return output.toByteArray();
  }

  private static byte[] gzip(byte[] bytes) throws IOException {
    var output = new ByteArrayOutputStream();
    try (var codec = new GZIPOutputStream(output)) {
      codec.write(bytes);
    }
    return output.toByteArray();
  }

  private static List<String> headers(CookieStore store, URI uri) {
    return store.cookiesFor(uri).stream().map(Cookie::toRequestHeader).toList();
  }

  private static HTTPResponse redirect(int status, String location) throws Exception {
    Constructor<HTTPResponse> constructor = HTTPResponse.class.getDeclaredConstructor(URI.class, int.class, Map.class, ResponseBody.class);
    constructor.setAccessible(true);
    var body = responseBody(new byte[0], null, 0, new ArrayList<>());
    return constructor.newInstance(Origin, status, Map.of(Headers.Location, List.of(location)), body);
  }

  private static ResponseBody responseBody(byte[] body, String encoding, int maxBytes, List<Boolean> release) throws IOException {
    var header = "HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n" +
        (encoding == null ? "" : "Content-Encoding: " + encoding + "\r\n") + "\r\n";
    var wire = new ByteArrayOutputStream();
    wire.write(header.getBytes(StandardCharsets.US_ASCII));
    wire.write(body);
    return ResponseParser.read(HTTPMethod.GET, new ByteArrayInputStream(wire.toByteArray()), release::add, maxBytes).body();
  }

  private static final class MutableClock extends Clock {
    private Instant now = Instant.parse("2026-01-01T00:00:00Z");

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return Clock.fixed(now, zone);
    }
  }
}
