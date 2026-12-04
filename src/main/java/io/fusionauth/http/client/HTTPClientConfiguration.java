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

import java.net.URI;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import javax.net.ssl.SSLContext;

import io.fusionauth.http.client.internal.stage2.ClientSettings;
import io.fusionauth.http.client.internal.stage3.SSLEngineFactory;
import io.fusionauth.http.client.internal.stage5.Origin;

/**
 * Builder for HTTP client settings. A client takes a snapshot at construction.
 */
public final class HTTPClientConfiguration {
  private final Map<Origin, Authenticator> authenticators = new HashMap<>();
  private int connectTimeoutMillis = 10_000;
  private CookieStore cookieStore;
  private boolean followRedirects = true;
  private int idleConnectionTimeoutMillis = 15_000;
  private int maxBufferedBodyBytes = 8 * 1024 * 1024;
  private int maxConnections = 64;
  private int maxConnectionsPerHost = 8;
  private int maxRedirects = 10;
  private int poolAcquireTimeoutMillis = 30_000;
  private ProxyConfiguration proxy;
  private int readTimeoutMillis = 30_000;
  private SSLContext sslContext;
  private int tlsHandshakeTimeoutMillis = 10_000;
  private List<String> tlsProtocols = List.of("TLSv1.3", "TLSv1.2");
  private int writeTimeoutMillis = 30_000;

  /**
   * Creates the default configuration with a 10-second connect timeout, a 30-second read, write and pool wait,
   * a 15-second idle timeout, 64 total connections, 8 per origin and an 8 MiB body limit.
   * HTTPS uses the JVM default context, TLS 1.3 and 1.2, and a 10-second TLS handshake timeout.
   */
  public HTTPClientConfiguration() {
  }

  /**
   * Associates an authenticator with an origin's scheme, host and effective port.
   * @param origin an HTTP or HTTPS origin URI, with an optional root path
   * @param authenticator the authenticator for this origin
   * @return this configuration
   * @throws IllegalArgumentException if the URI is not an HTTP or HTTPS origin
   * @throws NullPointerException if an argument is null
   */
  public HTTPClientConfiguration withAuthenticator(URI origin, Authenticator authenticator) {
    Origin key = Origin.of(Objects.requireNonNull(origin, "origin"));
    if ((!origin.getRawPath().isEmpty() && !origin.getRawPath().equals("/")) ||
        origin.getRawQuery() != null || origin.getRawFragment() != null) {
      throw new IllegalArgumentException("Expected an origin URI without a resource path, query or fragment");
    }
    authenticators.put(key, Objects.requireNonNull(authenticator, "authenticator"));
    return this;
  }

  /**
   * Sets the TCP connect timeout. System name resolution is separate.
   *
   * @param timeout a positive duration representable in socket milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withConnectTimeout(Duration timeout) {
    connectTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Uses a supplied cookie store, which can be shared by multiple clients.
   * @param store the store to use
   * @return this configuration
   * @throws NullPointerException if store is null
   */
  public HTTPClientConfiguration withCookieStore(CookieStore store) {
    cookieStore = Objects.requireNonNull(store, "store");
    return this;
  }

  /**
   * Enables or disables automatic redirects. Enabled by default.
   * @param enabled whether to follow eligible redirects
   * @return this configuration
   */
  public HTTPClientConfiguration withFollowRedirects(boolean enabled) {
    followRedirects = enabled;
    return this;
  }

  /**
   * Sets how long an unused connection can remain in the pool.
   * @param timeout a positive duration representable in milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withIdleConnectionTimeout(Duration timeout) {
    idleConnectionTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Sets the maximum number of response bytes buffered by {@link HTTPResponse#bodyAsString()}.
   *
   * @param limit the maximum size in bytes, where zero allows only empty bodies
   * @return this configuration
   * @throws IllegalArgumentException if the limit is negative
   */
  public HTTPClientConfiguration withMaxBufferedBodyBytes(int limit) {
    if (limit < 0) {
      throw new IllegalArgumentException("The response buffer limit must be non-negative");
    }
    maxBufferedBodyBytes = limit;
    return this;
  }

  /**
   * Bounds idle, active and opening TCP connections across all origins.
   * @param max the positive connection limit
   * @return this configuration
   * @throws IllegalArgumentException if max is less than one
   */
  public HTTPClientConfiguration withMaxConnections(int max) {
    maxConnections = connectionLimit(max);
    return this;
  }

  /**
   * Bounds idle, active and opening TCP connections per scheme, host and effective port.
   * @param max the positive connection limit per origin
   * @return this configuration
   * @throws IllegalArgumentException if max is less than one
   */
  public HTTPClientConfiguration withMaxConnectionsPerHost(int max) {
    maxConnectionsPerHost = connectionLimit(max);
    return this;
  }

  /**
   * Sets how long a request can wait for an available pool slot before a socket timeout.
   * @param timeout a positive duration representable in milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withPoolAcquireTimeout(Duration timeout) {
    poolAcquireTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Sets the maximum wait for input on an established connection.
   *
   * @param timeout a positive duration representable in socket milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withReadTimeout(Duration timeout) {
    readTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Sets the maximum wait for a bounded TCP write to complete.
   * @param timeout a positive duration representable in milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withWriteTimeout(Duration timeout) {
    writeTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Supplies an initialized context for HTTPS trust and optional client credentials.
   * The client configures HTTPS hostname verification for each connection.
   *
   * @param context the SSL context
   * @return this configuration
   * @throws NullPointerException if context is null
   */
  public HTTPClientConfiguration withSSLContext(SSLContext context) {
    sslContext = Objects.requireNonNull(context, "context");
    return this;
  }

  /**
   * Sets the deadline for the initial TLS handshake, starting after TCP connect.
   *
   * @param timeout a positive duration representable in milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withTlsHandshakeTimeout(Duration timeout) {
    tlsHandshakeTimeoutMillis = timeoutMillis(timeout);
    return this;
  }

  /**
   * Sets the TLS versions offered for HTTPS. TLS 1.0 and 1.1 require an explicit selection
   * and remain subject to the installed provider and JVM security policy.
   * Connecting with a version unavailable from the context provider fails with an SSL exception.
   *
   * @param protocols one or more distinct JSSE names from TLSv1, TLSv1.1, TLSv1.2 and TLSv1.3
   * @return this configuration
   * @throws IllegalArgumentException if the list is empty or contains an invalid or repeated name
   * @throws NullPointerException if the array or an element is null
   */
  public HTTPClientConfiguration withTlsProtocols(String... protocols) {
    tlsProtocols = SSLEngineFactory.validateProtocols(protocols);
    return this;
  }

  /**
   * Sets the maximum number of automatic redirects per exchange. The default is ten.
   * @param max the non-negative limit, where zero rejects the first eligible redirect
   * @return this configuration
   * @throws IllegalArgumentException if the limit is negative
   */
  public HTTPClientConfiguration withMaxRedirects(int max) {
    if (max < 0) {
      throw new IllegalArgumentException("The redirect limit must be non-negative");
    }
    maxRedirects = max;
    return this;
  }

  /**
   * Routes this client's requests through the configured proxy.
   * @param proxy the immutable proxy configuration
   * @return this configuration
   * @throws NullPointerException if proxy is null
   */
  public HTTPClientConfiguration withProxy(ProxyConfiguration proxy) {
    this.proxy = Objects.requireNonNull(proxy, "proxy");
    return this;
  }

  ClientSettings snapshot() {
    return new ClientSettings(connectTimeoutMillis, readTimeoutMillis, writeTimeoutMillis, poolAcquireTimeoutMillis,
                              idleConnectionTimeoutMillis, maxBufferedBodyBytes, maxConnections, maxConnectionsPerHost,
                              new SSLEngineFactory(sslContext, tlsProtocols), tlsHandshakeTimeoutMillis,
                              followRedirects, maxRedirects, cookieStore == null ? new CookieStore() : cookieStore,
                              Map.copyOf(authenticators), proxy == null ? null : proxy.snapshot());
  }

  private static int connectionLimit(int max) {
    if (max < 1) {
      throw new IllegalArgumentException("The connection limit must be positive");
    }
    return max;
  }

  private static int timeoutMillis(Duration timeout) {
    Objects.requireNonNull(timeout, "timeout");
    if (timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofMillis(Integer.MAX_VALUE)) > 0) {
      throw new IllegalArgumentException("The timeout must be positive and at most " + Integer.MAX_VALUE + " ms");
    }
    long millis = timeout.toMillis();
    return (int) (timeout.getNano() % 1_000_000 == 0 ? millis : millis + 1);
  }
}
