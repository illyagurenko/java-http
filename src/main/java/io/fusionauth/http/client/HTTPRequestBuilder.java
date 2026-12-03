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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.RequestWriter;

/**
 * Mutable builder for repeated, sequential execution. Each execution uses a snapshot of the request.
 *
 * <pre>{@code
 * try (HTTPClient client = new HTTPClient();
 *      HTTPResponse response = client.post("http://localhost:8080/users")
 *          .header("Content-Type", "application/json")
 *          .body("{\"name\":\"John\"}")
 *          .execute()) {
 *   System.out.println(response.statusCode());
 * }
 * }</pre>
 */
public final class HTTPRequestBuilder {
  private static final Set<HTTPMethod> Methods = Set.of(HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.POST, HTTPMethod.PUT,
                                                       HTTPMethod.DELETE, HTTPMethod.PATCH, HTTPMethod.OPTIONS);

  private final HTTPClient client;
  private final List<Map.Entry<String, String>> headers = new ArrayList<>();
  private final HTTPMethod method;
  private final URI uri;
  private byte[] body;

  HTTPRequestBuilder(HTTPClient client, HTTPMethod method, URI uri) {
    if (!Methods.contains(Objects.requireNonNull(method, "method"))) {
      throw new IllegalArgumentException("Unsupported HTTP method");
    }
    String scheme = uri.getScheme();
    if ((!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) ||
        uri.getHost() == null || uri.getRawUserInfo() != null ||
        uri.getPort() == 0 || uri.getPort() > 65_535 || uri.getRawAuthority().endsWith(":")) {
      throw new IllegalArgumentException("Expected an absolute HTTP or HTTPS URL with a host and an optional valid port");
    }
    this.client = client;
    this.method = method;
    this.uri = URI.create(uri.toASCIIString());
  }

  /**
   * Sets a UTF-8 request body.
   * @param body the text to encode
   * @return this builder
   * @throws NullPointerException if body is null
   */
  public HTTPRequestBuilder body(String body) {
    this.body = body.getBytes(StandardCharsets.UTF_8);
    return this;
  }

  /**
   * Sets a binary body by copying the supplied bytes.
   * @param body the request payload
   * @return this builder
   * @throws NullPointerException if body is null
   */
  public HTTPRequestBuilder body(byte[] body) {
    this.body = body.clone();
    return this;
  }

  /**
   * Executes a request and returns once the final response headers have been read.
   * The caller must read the body or close the response.
   * @return the HTTP response, including responses with error status codes
   * @throws IOException if execution fails or the client is closed
   */
  public HTTPResponse execute() throws IOException {
    return client.execute(snapshot());
  }

  /**
   * Schedules a snapshot of the request on a virtual thread. The caller must read or close any delivered response.
   * Cancelling the returned future before completion abandons the request and its connection.
   *
   * @return a future completed after final headers are received or completed exceptionally if execution fails
   */
  public CompletableFuture<HTTPResponse> executeAsync() {
    return client.executeAsync(snapshot());
  }

  /**
   * Appends a request header value. Framing and connection headers are managed by the client.
   *
   * @param name a valid HTTP field name
   * @param value a field value representable as HTTP octets
   * @return this builder
   * @throws IllegalArgumentException if the field is reserved or contains invalid characters
   * @throws NullPointerException if an argument is null
   */
  public HTTPRequestBuilder header(String name, String value) {
    if (!RequestWriter.isFieldName(name) || !RequestWriter.isFieldValue(value) ||
        name.equalsIgnoreCase(Headers.Host) || name.equalsIgnoreCase(Headers.ContentLength) ||
        name.equalsIgnoreCase(Headers.TransferEncoding) || name.equalsIgnoreCase(Headers.Connection) ||
        name.equalsIgnoreCase("Trailer") || name.equalsIgnoreCase("Upgrade")) {
      throw new IllegalArgumentException("Invalid or reserved HTTP header");
    }
    headers.add(Map.entry(name, value));
    return this;
  }

  private ClientRequest snapshot() {
    return new ClientRequest(method, uri, List.copyOf(headers), body);
  }
}
