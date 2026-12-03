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

import java.time.Duration;
import java.util.Objects;

/**
 * Builder for HTTP client settings. A client takes a snapshot at construction.
 */
public final class HTTPClientConfiguration {
  private int connectTimeoutMillis = 10_000;
  private int idleConnectionTimeoutMillis = 15_000;
  private int maxBufferedBodyBytes = 8 * 1024 * 1024;
  private int maxConnections = 64;
  private int maxConnectionsPerHost = 8;
  private int poolAcquireTimeoutMillis = 30_000;
  private int readTimeoutMillis = 30_000;
  private int writeTimeoutMillis = 30_000;

  /**
   * Creates the default configuration with a 10-second connect timeout, a 30-second read, write and pool wait,
   * a 15-second idle timeout, 64 total connections, 8 per origin and an 8 MiB body limit.
   */
  public HTTPClientConfiguration() {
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

  Settings snapshot() {
    return new Settings(connectTimeoutMillis, readTimeoutMillis, writeTimeoutMillis, poolAcquireTimeoutMillis,
                        idleConnectionTimeoutMillis, maxBufferedBodyBytes, maxConnections, maxConnectionsPerHost);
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

  record Settings(int connectTimeoutMillis, int readTimeoutMillis, int writeTimeoutMillis, int poolAcquireTimeoutMillis,
                  int idleConnectionTimeoutMillis, int maxBufferedBodyBytes, int maxConnections, int maxConnectionsPerHost) {
  }
}
