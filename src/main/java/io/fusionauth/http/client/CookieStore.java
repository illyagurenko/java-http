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
package io.fusionauth.http.client;

import java.net.IDN;
import java.net.URI;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import io.fusionauth.http.Cookie;
import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage4.PublicSuffixes;

/**
 * Thread-safe, in-memory HTTP cookie storage. SameSite and HttpOnly are retained as metadata.
 * Cookie selection uses the destination URI. There is no browser site or script context.
 */
public final class CookieStore {
  private final Clock clock;
  private final Map<Key, Stored> cookies = new LinkedHashMap<>();

  /**
   * Creates an empty store using the system clock.
   */
  public CookieStore() {
    this(Clock.systemUTC());
  }

  CookieStore(Clock clock) {
    this.clock = clock;
  }

  /**
   * Removes all cookies from the store.
   */
  public synchronized void clear() {
    cookies.clear();
  }

  /**
   * Returns copies of unexpired cookies that match the URI, longest paths first and oldest first within a length.
   *
   * @param uri the HTTP or HTTPS destination
   * @return an immutable list containing independent cookie copies
   * @throws NullPointerException if uri is null
   */
  public synchronized List<Cookie> cookiesFor(URI uri) {
    Objects.requireNonNull(uri, "uri");
    String host = host(uri);
    if (host == null) {
      return List.of();
    }
    String path = path(uri);
    expire(clock.instant());
    return cookies.entrySet().stream()
        .filter(entry -> entry.getValue().matches(entry.getKey(), host, path, secure(uri)))
        .sorted(Comparator.comparingInt((Map.Entry<Key, Stored> entry) -> entry.getKey().path().length()).reversed())
        .map(entry -> new Cookie(entry.getValue().cookie()))
        .toList();
  }

  void receive(URI uri, List<String> values) {
    String host = host(uri);
    if (host == null || values.isEmpty()) {
      return;
    }
    var pending = new ArrayList<Pending>();
    for (String value : values) {
      Pending cookie = prepare(uri, host, value);
      if (cookie != null) {
        pending.add(cookie);
      }
    }
    Instant now = clock.instant();
    synchronized (this) {
      expire(now);
      for (Pending cookie : pending) {
        store(cookie, now, secure(uri));
      }
    }
  }

  private void expire(Instant now) {
    cookies.values().removeIf(cookie -> !cookie.expires().isAfter(now));
  }

  private static Pending prepare(URI uri, String host, String value) {
    Cookie cookie;
    try {
      // The shared parser uses DateTools for Expires. A final separator also terminates quoted values.
      cookie = Cookie.fromResponseHeader(value + ";");
    } catch (IllegalArgumentException | IndexOutOfBoundsException ignored) {
      return null;
    }
    if (cookie == null || cookie.name == null || cookie.value == null ||
        !RequestWriter.isFieldName(cookie.name) || !cookie.value.chars().allMatch(CookieStore::cookieOctet) ||
        (cookie.secure && !secure(uri))) {
      return null;
    }

    boolean hostOnly = cookie.domain == null || cookie.domain.isBlank();
    String domain = host;
    if (!hostOnly) {
      try {
        domain = IDN.toASCII(cookie.domain.strip().replaceFirst("^\\.", ""), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
      } catch (IllegalArgumentException ignored) {
        return null;
      }
      if (!domainMatches(host, domain)) {
        return null;
      }
      if (ipLiteral(host) || !PublicSuffixes.permitsDomain(domain)) {
        if (!domain.equals(host)) {
          return null;
        }
        hostOnly = true;
      }
    }

    String path = cookie.path != null && cookie.path.startsWith("/") ? cookie.path : defaultPath(uri);
    cookie.domain = domain;
    cookie.path = path;
    return new Pending(new Key(cookie.name, domain, path), cookie, hostOnly);
  }

  private void store(Pending pending, Instant now, boolean secure) {
    Key key = pending.key();
    Cookie cookie = pending.cookie();
    Stored previous = cookies.get(key);
    if (previous != null && previous.cookie().secure && !secure) {
      return;
    }

    Instant expires = expiration(cookie, now);
    if (!expires.isAfter(now)) {
      cookies.remove(key);
    } else {
      cookies.put(key, new Stored(new Cookie(cookie), pending.hostOnly(), expires));
    }
  }

  private static boolean cookieOctet(int ch) {
    return ch >= 0x21 && ch <= 0x7e && ch != '"' && ch != ',' && ch != ';' && ch != '\\';
  }

  private static String defaultPath(URI uri) {
    String path = path(uri);
    int end = path.lastIndexOf('/');
    return end <= 0 ? "/" : path.substring(0, end);
  }

  private static boolean domainMatches(String host, String domain) {
    return host.equals(domain) || (!ipLiteral(host) && host.endsWith("." + domain));
  }

  private static Instant expiration(Cookie cookie, Instant now) {
    if (cookie.maxAge != null) {
      if (cookie.maxAge <= 0) {
        return Instant.MIN;
      }
      try {
        return now.plusSeconds(cookie.maxAge);
      } catch (DateTimeException | ArithmeticException e) {
        return Instant.MAX;
      }
    }
    return cookie.expires == null ? Instant.MAX : cookie.expires.toInstant();
  }

  private static String host(URI uri) {
    return uri.getHost() == null || (!secure(uri) && !"http".equalsIgnoreCase(uri.getScheme()))
        ? null : uri.getHost().toLowerCase(Locale.ROOT);
  }

  private static boolean ipLiteral(String host) {
    return host.indexOf(':') >= 0 || host.chars().allMatch(ch -> ch == '.' || ch >= '0' && ch <= '9');
  }

  private static String path(URI uri) {
    return uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
  }

  private static boolean secure(URI uri) {
    return "https".equalsIgnoreCase(uri.getScheme());
  }

  private record Key(String name, String domain, String path) {
  }

  private record Pending(Key key, Cookie cookie, boolean hostOnly) {
  }

  private record Stored(Cookie cookie, boolean hostOnly, Instant expires) {
    boolean matches(Key key, String host, String path, boolean secure) {
      return (!cookie.secure || secure) && (hostOnly ? host.equals(key.domain()) : domainMatches(host, key.domain())) &&
          (path.equals(key.path()) || path.startsWith(key.path()) &&
              (key.path().endsWith("/") || path.charAt(key.path().length()) == '/'));
    }
  }
}
