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
 * Builder for synchronous HTTP client settings. A client takes a snapshot at construction.
 */
public final class HTTPClientConfiguration {
  private int connectTimeoutMillis = 10_000;
  private int maxBufferedBodyBytes = 8 * 1024 * 1024;
  private int readTimeoutMillis = 30_000;

  /** Creates a configuration with a 10-second connect timeout, 30-second read timeout and 8 MiB body limit. */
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
    connectTimeoutMillis = socketMillis(timeout);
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
   * Sets the maximum wait for input on an established connection.
   *
   * @param timeout a positive duration representable in socket milliseconds
   * @return this configuration
   * @throws IllegalArgumentException if the timeout is out of range
   * @throws NullPointerException if timeout is null
   */
  public HTTPClientConfiguration withReadTimeout(Duration timeout) {
    readTimeoutMillis = socketMillis(timeout);
    return this;
  }

  Settings snapshot() {
    return new Settings(connectTimeoutMillis, readTimeoutMillis, maxBufferedBodyBytes);
  }

  private static int socketMillis(Duration timeout) {
    Objects.requireNonNull(timeout, "timeout");
    if (timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofMillis(Integer.MAX_VALUE)) > 0) {
      throw new IllegalArgumentException("The timeout must be positive and at most " + Integer.MAX_VALUE + " ms");
    }
    long millis = timeout.toMillis();
    return (int) (timeout.getNano() % 1_000_000 == 0 ? millis : millis + 1);
  }

  record Settings(int connectTimeoutMillis, int readTimeoutMillis, int maxBufferedBodyBytes) {
  }
}
