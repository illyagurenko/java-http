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
package io.fusionauth.http.client.internal.stage5;

import java.io.IOException;
import java.io.OutputStream;
import java.net.ProtocolException;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import io.fusionauth.http.client.AuthenticationChallenge;
import io.fusionauth.http.client.AuthenticationRequest;
import io.fusionauth.http.client.Authenticator;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage4.ContentCoding;
import io.fusionauth.http.client.internal.stage4.RequestBody;

public final class AuthExchange {
  public static final String Authorization = "Authorization";
  public static final String ProxyAuthorization = "Proxy-Authorization";
  public static final String WWWAuthenticate = "WWW-Authenticate";
  public static final String ProxyAuthenticate = "Proxy-Authenticate";

  private final Authenticator authenticator;
  private final AuthenticationRequest context;
  private String header;
  private int retries;

  public AuthExchange(Authenticator authenticator, AuthenticationRequest context) {
    this.authenticator = authenticator;
    this.context = context;
  }

  public String header() {
    return header;
  }

  public void start() throws IOException {
    if (authenticator != null) {
      header = authorization(List.of());
    }
  }

  public boolean retry(List<String> fields, boolean repeatable) throws IOException {
    if (authenticator == null || !repeatable || retries >= 2 || fields.isEmpty()) {
      return false;
    }
    var challenges = ChallengeParser.parse(fields);
    if (retries == 1) {
      challenges = staleChallenges(challenges);
    }
    if (challenges.isEmpty()) {
      return false;
    }
    String updated = authorization(challenges);
    if (updated == null || Objects.equals(header, updated)) {
      return false;
    }
    header = updated;
    retries++;
    return true;
  }

  public static boolean hasHeader(ClientRequest request, String name) {
    return request.headers().stream().anyMatch(field -> field.getKey().equalsIgnoreCase(name));
  }

  public static ClientRequest withHeader(ClientRequest request, String name, String value) {
    var headers = new ArrayList<Map.Entry<String, String>>(request.headers().size() + 1);
    request.headers().stream().filter(field -> !field.getKey().equalsIgnoreCase(name)).forEach(headers::add);
    if (value != null) {
      headers.add(Map.entry(name, value));
    }
    return request.withHeaders(headers);
  }

  public static AuthenticationRequest context(ClientRequest request, String target, boolean proxy) {
    return new AuthenticationRequest(request.uri(), request.method(), target, proxy,
        algorithm -> digest(request.body(), request.compression(), algorithm));
  }

  private String authorization(List<AuthenticationChallenge> challenges) throws IOException {
    String value = authenticator.authorize(context, challenges).orElse(null);
    if (value != null && (value.isBlank() || !RequestWriter.isFieldValue(value))) {
      throw new ProtocolException("Authenticator returned an invalid header value");
    }
    return value;
  }

  private List<AuthenticationChallenge> staleChallenges(List<AuthenticationChallenge> challenges) {
    if (header == null) {
      return List.of();
    }
    var previous = ChallengeParser.parse(List.of(header)).stream()
        .filter(challenge -> challenge.scheme().equalsIgnoreCase("Digest"))
        .map(challenge -> challenge.parameters().get("nonce"))
        .filter(Objects::nonNull).findFirst();
    if (previous.isEmpty()) {
      return List.of();
    }
    return challenges.stream().filter(challenge -> challenge.scheme().equalsIgnoreCase("Digest") &&
        "true".equalsIgnoreCase(challenge.parameters().get("stale")) &&
        !Objects.equals(previous.get(), challenge.parameters().get("nonce"))).toList();
  }

  private static Optional<byte[]> digest(RequestBody body, String compression, String algorithm) throws IOException {
    if (body != null && !body.repeatable()) {
      return Optional.empty();
    }
    try {
      MessageDigest digest = MessageDigest.getInstance(algorithm);
      if (body != null) {
        ContentCoding.writeEntity(body, body.length(), compression,
            new DigestOutputStream(OutputStream.nullOutputStream(), digest));
      }
      return Optional.of(digest.digest());
    } catch (NoSuchAlgorithmException e) {
      throw new IOException("Unknown HTTP entity digest algorithm", e);
    }
  }
}
