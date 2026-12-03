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

import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import io.fusionauth.http.client.internal.stage5.Credentials;
import io.fusionauth.http.client.internal.stage5.Origin;

/**
 * Challenge-based HTTP Digest authorization, with an atomic nonce count for each protection scope.
 */
public final class DigestAuthenticator implements Authenticator {
  private static final HexFormat Hex = HexFormat.of();
  private static final SecureRandom Random = new SecureRandom();

  private final ConcurrentHashMap<Nonce, AtomicLong> counts = new ConcurrentHashMap<>();
  private final Supplier<String> cnonce;
  private final Credentials credentials;

  /**
   * Creates a Digest authenticator.
   *
   * @param username the user name
   * @param password the password, copied at construction
   * @throws IllegalArgumentException for an invalid username or password
   * @throws NullPointerException     if an argument is null
   */
  public DigestAuthenticator(String username, char[] password) {
    this(username, password, DigestAuthenticator::randomCnonce);
  }

  DigestAuthenticator(String username, char[] password, Supplier<String> cnonce) {
    this.credentials = new Credentials(username, password);
    this.cnonce = cnonce;
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public Optional<String> authorize(AuthenticationRequest request, List<AuthenticationChallenge> challenges) throws IOException {
    var offers = challenges.stream()
        .filter(challenge -> challenge.scheme().equalsIgnoreCase("Digest"))
        .map(challenge -> Offer.of(challenge.parameters()))
        .flatMap(Optional::stream)
        .sorted(Comparator.comparingInt(Offer::rank).reversed())
        .toList();
    for (Offer offer : offers) {
      var header = header(request, offer);
      if (header.isPresent()) {
        return header;
      }
    }
    return Optional.empty();
  }

  private Optional<String> header(AuthenticationRequest request, Offer offer) throws IOException {
    Map<String, String> fields = offer.fields();
    String realm = fields.get("realm");
    String nonce = fields.get("nonce");
    String charset = fields.get("charset");
    if (realm == null || nonce == null || nonce.isEmpty() || (charset != null && !charset.equalsIgnoreCase("UTF-8"))) {
      return Optional.empty();
    }
    String qop = null;
    String a2 = request.method().name() + ":" + request.requestTarget();
    if (fields.containsKey("qop")) {
      List<String> options = Arrays.stream(fields.get("qop").toLowerCase(Locale.ROOT).split(",")).map(String::trim).toList();
      if (options.contains("auth")) {
        qop = "auth";
      } else if (options.contains("auth-int")) {
        var entity = request.digestEntity(offer.jdkName());
        if (entity.isEmpty()) {
          return Optional.empty();
        }
        qop = "auth-int";
        a2 += ":" + Hex.formatHex(entity.get());
      } else {
        return Optional.empty();
      }
    }

    var encoding = charset == null ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8;
    var md = messageDigest(offer.jdkName());
    String username;
    String ha1;
    try {
      byte[] name = Credentials.encode(credentials.username(), encoding);
      username = new String(name, StandardCharsets.ISO_8859_1);
      md.update(name);
      md.update((byte) ':');
      md.update(realm.getBytes(StandardCharsets.ISO_8859_1));
      md.update((byte) ':');
      byte[] secret = credentials.password(encoding);
      try {
        ha1 = Hex.formatHex(md.digest(secret));
      } finally {
        Arrays.fill(secret, (byte) 0);
      }
    } catch (CharacterCodingException e) {
      return Optional.empty();
    }

    String clientNonce = qop != null || offer.session() ? cnonce.get() : null;
    if (offer.session()) {
      ha1 = hash(md, ha1 + ":" + nonce + ":" + clientNonce);
    }
    String auxiliary = "";
    String nc = null;
    if (qop != null) {
      var key = new Nonce(request.proxy() ? null : Origin.of(request.uri()), realm, nonce);
      long count = counts.computeIfAbsent(key, ignored -> new AtomicLong()).incrementAndGet();
      if (count > 0xffff_ffffL) {
        return Optional.empty();
      }
      nc = Hex.toHexDigits((int) count);
      auxiliary = nc + ":" + clientNonce + ":" + qop + ":";
    }
    String response = hash(md, ha1 + ":" + nonce + ":" + auxiliary + hash(md, a2));

    boolean userhash = "true".equalsIgnoreCase(fields.get("userhash"));
    var header = new StringBuilder("Digest username=").append(quote(userhash ? hash(md, username + ":" + realm) : username))
        .append(", realm=").append(quote(realm)).append(", nonce=").append(quote(nonce))
        .append(", uri=").append(quote(request.requestTarget())).append(", response=").append(quote(response))
        .append(", algorithm=").append(offer.wireName());
    if (fields.containsKey("opaque")) {
      header.append(", opaque=").append(quote(fields.get("opaque")));
    }
    if (userhash) {
      header.append(", userhash=true");
    }
    if (qop != null) {
      header.append(", qop=").append(qop).append(", nc=").append(nc);
    }
    if (clientNonce != null) {
      header.append(", cnonce=").append(quote(clientNonce));
    }
    return Optional.of(header.toString());
  }

  private static String hash(MessageDigest digest, String value) {
    return Hex.formatHex(digest.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
  }

  private static MessageDigest messageDigest(String algorithm) throws IOException {
    try {
      return MessageDigest.getInstance(algorithm);
    } catch (NoSuchAlgorithmException e) {
      throw new IOException("Digest authentication algorithm is unavailable", e);
    }
  }

  private static String quote(String value) {
    return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
  }

  private static String randomCnonce() {
    byte[] bytes = new byte[16];
    Random.nextBytes(bytes);
    return Hex.formatHex(bytes);
  }

  private record Nonce(Origin origin, String realm, String nonce) {
  }

  private record Offer(Map<String, String> fields, String jdkName, String wireName, boolean session, int rank) {
    static Optional<Offer> of(Map<String, String> fields) {
      String name = fields.getOrDefault("algorithm", "MD5").toUpperCase(Locale.ROOT);
      boolean session = name.endsWith("-SESS");
      String base = session ? name.substring(0, name.length() - 5) : name;
      int rank = switch (base) {
        case "SHA-512-256" -> 3;
        case "SHA-256" -> 2;
        case "MD5" -> 1;
        default -> 0;
      };
      return rank == 0 ? Optional.empty() : Optional.of(new Offer(fields, base.equals("SHA-512-256") ? "SHA-512/256" : base,
          base + (session ? "-sess" : ""), session, rank));
    }
  }
}
