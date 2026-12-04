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
package io.fusionauth.http.client.internal.stage2;

import java.net.URI;

import io.fusionauth.http.client.internal.stage5.Origin;
import io.fusionauth.http.client.internal.stage5.ProxySettings;

public record Route(String scheme, String host, int port, ProxySettings proxy) {
  static Route of(URI uri) {
    return of(uri, null);
  }

  static Route of(URI uri, ProxySettings proxy) {
    Origin origin = Origin.of(uri);
    return new Route(origin.scheme(), origin.host(), origin.port(), proxy);
  }
}
