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
import java.net.URI;
import java.util.Objects;
import java.util.Optional;

import io.fusionauth.http.HTTPMethod;

/**
 * Information needed to authenticate an HTTP request.
 *
 * @param uri           the destination URI
 * @param method        the HTTP method
 * @param requestTarget the exact request-target on the wire
 * @param proxy         whether authorization is for an HTTP proxy
 * @param entityDigest  the provider of hashes for replayable entities
 */
public record AuthenticationRequest(URI uri, HTTPMethod method, String requestTarget, boolean proxy, EntityDigest entityDigest) {
  /**
   * Creates the authentication request.
   *
   * @throws NullPointerException if any reference component is null
   */
  public AuthenticationRequest {
    Objects.requireNonNull(uri);
    Objects.requireNonNull(method);
    Objects.requireNonNull(requestTarget);
    Objects.requireNonNull(entityDigest);
  }

  /**
   * Hashes the content-encoded entity, prior to transfer framing.
   *
   * @param algorithm the JDK message digest algorithm name
   * @return a copy of the digest, or empty for a one-shot entity
   * @throws IOException if obtaining the digest fails
   */
  public Optional<byte[]> digestEntity(String algorithm) throws IOException {
    return entityDigest.digest(algorithm).map(byte[]::clone);
  }

  /**
   * Computes an entity digest without claiming a one-shot source.
   */
  @FunctionalInterface
  public interface EntityDigest {
    /**
     * Computes the requested digest.
     *
     * @param algorithm the JDK message digest algorithm name
     * @return the digest, or empty if the entity cannot be replayed
     * @throws IOException if obtaining the digest fails
     */
    Optional<byte[]> digest(String algorithm) throws IOException;
  }
}
