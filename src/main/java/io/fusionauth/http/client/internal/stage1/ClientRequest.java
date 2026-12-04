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
package io.fusionauth.http.client.internal.stage1;

import java.net.URI;
import java.util.List;
import java.util.Map;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.Authenticator;
import io.fusionauth.http.client.internal.stage4.RequestBody;

public record ClientRequest(HTTPMethod method, URI uri, List<Map.Entry<String, String>> headers, RequestBody body,
                            String compression, Authenticator authenticator) {
  public ClientRequest(HTTPMethod method, URI uri, List<Map.Entry<String, String>> headers, RequestBody body, String compression) {
    this(method, uri, headers, body, compression, null);
  }

  public ClientRequest(HTTPMethod method, URI uri, List<Map.Entry<String, String>> headers, byte[] body) {
    this(method, uri, headers, body == null ? null : RequestBody.bytes(body), null);
  }

  public static int port(URI uri) {
    return uri.getPort() == -1 ? defaultPort(uri) : uri.getPort();
  }

  static int defaultPort(URI uri) {
    return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
  }

  public static boolean supports(URI uri) {
    String scheme = uri.getScheme();
    return ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) && uri.getHost() != null &&
        uri.getRawUserInfo() == null && uri.getPort() != 0 && uri.getPort() <= 65_535 && !uri.getRawAuthority().endsWith(":");
  }

  public ClientRequest withHeaders(List<Map.Entry<String, String>> fields) {
    return new ClientRequest(method, uri, List.copyOf(fields), body, compression, authenticator);
  }
}
