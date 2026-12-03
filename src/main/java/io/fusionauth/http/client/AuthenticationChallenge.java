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

import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * An authentication challenge with normalized, immutable parameter names.
 *
 * @param scheme     the authentication scheme
 * @param parameters the unquoted parameter values
 */
public record AuthenticationChallenge(String scheme, Map<String, String> parameters) {
  /**
   * Copies the parameters and converts their names to lowercase.
   *
   * @throws NullPointerException if a scheme, parameter name or value is null
   */
  public AuthenticationChallenge {
    Objects.requireNonNull(scheme, "scheme");
    var copy = new TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
    parameters.forEach((name, value) -> copy.put(name.toLowerCase(Locale.ROOT), Objects.requireNonNull(value)));
    parameters = java.util.Collections.unmodifiableMap(copy);
  }
}
