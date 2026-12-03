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

import java.net.URI;
import java.util.Locale;

import io.fusionauth.http.client.internal.stage1.ClientRequest;

public record Origin(String scheme, String host, int port) {
  public static Origin of(URI uri) {
    if (!ClientRequest.supports(uri)) {
      throw new IllegalArgumentException("Expected an HTTP or HTTPS origin");
    }
    String host = uri.getHost();
    int zone = host.indexOf('%');
    host = zone < 0 ? host.toLowerCase(Locale.ROOT) :
        host.substring(0, zone).toLowerCase(Locale.ROOT) + host.substring(zone);
    return new Origin(uri.getScheme().toLowerCase(Locale.ROOT), host, ClientRequest.port(uri));
  }
}
