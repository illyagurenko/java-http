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

import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import io.fusionauth.http.client.internal.stage5.Credentials;

/**
 * HTTP Basic authentication. A challenge advertising UTF-8 selects that encoding. Otherwise this
 * implementation uses ISO-8859-1. Basic credentials are reversible and require TLS for confidentiality.
 */
public final class BasicAuthenticator implements Authenticator {
  private final Credentials credentials;
  private final boolean preemptive;

  /**
   * Creates an authenticator that responds to a Basic challenge.
   *
   * @param username the user name, without a colon or control characters
   * @param password the password, copied at construction
   * @throws IllegalArgumentException for an invalid username or password
   * @throws NullPointerException     if an argument is null
   */
  public BasicAuthenticator(String username, char[] password) {
    this(new Credentials(username, password), false);
    if (username.indexOf(':') >= 0) {
      throw new IllegalArgumentException("Basic user names cannot contain a colon");
    }
  }

  private BasicAuthenticator(Credentials credentials, boolean preemptive) {
    this.credentials = credentials;
    this.preemptive = preemptive;
  }

  /**
   * Enables sending credentials on the first request to the configured scope.
   *
   * @return an authenticator with the same credentials and preemptive authorization
   */
  public BasicAuthenticator preemptive() {
    return new BasicAuthenticator(credentials, true);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public Optional<String> authorize(AuthenticationRequest request, List<AuthenticationChallenge> challenges) {
    if (challenges.isEmpty()) {
      return preemptive ? header(StandardCharsets.ISO_8859_1) : Optional.empty();
    }
    for (AuthenticationChallenge challenge : challenges) {
      if (!challenge.scheme().equalsIgnoreCase("Basic")) {
        continue;
      }
      String charset = challenge.parameters().get("charset");
      if (charset == null || charset.equalsIgnoreCase("UTF-8")) {
        var header = header(charset == null ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8);
        if (header.isPresent()) {
          return header;
        }
      }
    }
    return Optional.empty();
  }

  private Optional<String> header(Charset charset) {
    try {
      byte[] name = Credentials.encode(credentials.username() + ":", charset);
      byte[] secret = credentials.password(charset);
      byte[] pair = Arrays.copyOf(name, name.length + secret.length);
      try {
        System.arraycopy(secret, 0, pair, name.length, secret.length);
        return Optional.of("Basic " + Base64.getEncoder().encodeToString(pair));
      } finally {
        Arrays.fill(secret, (byte) 0);
        Arrays.fill(pair, (byte) 0);
      }
    } catch (CharacterCodingException e) {
      return Optional.empty();
    }
  }
}
