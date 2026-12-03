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
package io.fusionauth.http.client.internal.stage4;

import java.net.ProtocolException;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import io.fusionauth.http.Cookie;
import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.CookieStore;
import io.fusionauth.http.client.HTTPResponse;
import io.fusionauth.http.client.internal.stage1.ClientRequest;

public final class RedirectHandler {
  private final int limit;
  private final Set<Target> visited = new HashSet<>();
  private int redirects;

  public RedirectHandler(ClientRequest first, int limit) {
    this.limit = limit;
    visited.add(Target.of(first));
  }

  public ClientRequest next(ClientRequest current, HTTPResponse response) throws ProtocolException {
    int status = response.statusCode();
    if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
      return null;
    }
    List<String> locations = response.headers().getOrDefault(Headers.Location, List.of());
    if (locations.size() != 1 || locations.getFirst().isEmpty()) {
      return null;
    }
    URI destination = resolve(current.uri(), locations.getFirst());
    if (destination == null || !ClientRequest.supports(destination) ||
        ("https".equalsIgnoreCase(current.uri().getScheme()) && "http".equalsIgnoreCase(destination.getScheme()))) {
      return null;
    }
    boolean dropBody = status == 303 || (status == 301 || status == 302) && current.method().is(HTTPMethod.POST);
    if (!dropBody && current.body() != null && !current.body().repeatable()) {
      return null;
    }
    HTTPMethod method = dropBody && !current.method().is(HTTPMethod.HEAD) ? HTTPMethod.GET : current.method();
    boolean sameOrigin = sameOrigin(current.uri(), destination);
    var headers = current.headers().stream()
        .filter(field -> sameOrigin || !sensitive(field.getKey()))
        .filter(field -> !dropBody || !field.getKey().toLowerCase(Locale.ROOT).startsWith("content-"))
        .toList();
    ClientRequest next = new ClientRequest(method, destination, headers, dropBody ? null : current.body(),
        dropBody ? null : current.compression());
    if (redirects >= limit) {
      throw new ProtocolException("HTTP redirect limit exceeded");
    }
    if (!visited.add(Target.of(next))) {
      throw new ProtocolException("HTTP redirect loop detected");
    }
    redirects++;
    return next;
  }

  public static ClientRequest decorate(ClientRequest request, CookieStore store) {
    var headers = new ArrayList<>(request.headers());
    if (!hasHeader(headers, Headers.AcceptEncoding)) {
      headers.add(Map.entry(Headers.AcceptEncoding, ContentCoding.Accepted));
    }
    if (!hasHeader(headers, Headers.Cookie)) {
      String cookies = store.cookiesFor(request.uri()).stream().map(Cookie::toRequestHeader).collect(Collectors.joining("; "));
      if (!cookies.isEmpty()) {
        headers.add(Map.entry(Headers.Cookie, cookies));
      }
    }
    return new ClientRequest(request.method(), request.uri(), headers, request.body(), request.compression());
  }

  private static boolean hasHeader(List<Map.Entry<String, String>> headers, String name) {
    return headers.stream().anyMatch(field -> field.getKey().equalsIgnoreCase(name));
  }

  private static URI resolve(URI base, String location) {
    try {
      URI reference = URI.create(location);
      if (!reference.isAbsolute() && reference.getRawAuthority() == null && reference.getRawPath().isEmpty()) {
        String path = base.getRawPath();
        String query = reference.getRawQuery() == null ? base.getRawQuery() : reference.getRawQuery();
        return URI.create(base.getScheme() + "://" + base.getRawAuthority() + path + (query == null ? "" : "?" + query));
      }
      return URI.create(base.resolve(reference).toASCIIString());
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static boolean sameOrigin(URI from, URI to) {
    return from.getScheme().equalsIgnoreCase(to.getScheme()) && from.getHost().equalsIgnoreCase(to.getHost()) &&
        ClientRequest.port(from) == ClientRequest.port(to);
  }

  private static boolean sensitive(String field) {
    return field.equalsIgnoreCase("Authorization") || field.equalsIgnoreCase("Proxy-Authorization") ||
        field.equalsIgnoreCase(Headers.Cookie);
  }

  private record Target(HTTPMethod method, String scheme, String host, int port, String path, String query) {
    static Target of(ClientRequest request) {
      URI uri = request.uri().normalize();
      return new Target(request.method(), uri.getScheme().toLowerCase(Locale.ROOT), uri.getHost().toLowerCase(Locale.ROOT),
          ClientRequest.port(uri), uri.getRawPath().isEmpty() ? "/" : uri.getRawPath(), uri.getRawQuery());
    }
  }
}
