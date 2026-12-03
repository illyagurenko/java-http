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
import java.util.List;
import java.util.Optional;

/**
 * Supplies credentials for an origin or an HTTP proxy. Shared implementations must be thread-safe.
 */
@FunctionalInterface
public interface Authenticator {
  /**
   * Selects an authorization value. An empty challenge list requests preemptive authorization.
   *
   * @param request    the request and authentication role
   * @param challenges the server challenges in wire order
   * @return the complete header value, or empty to decline
   * @throws IOException if credentials or the request entity cannot be obtained
   */
  Optional<String> authorize(AuthenticationRequest request, List<AuthenticationChallenge> challenges) throws IOException;
}
