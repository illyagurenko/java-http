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
import java.util.HashSet;
import java.util.Set;

import io.fusionauth.http.HTTPMethod;

/**
 * Synchronous HTTP/1.1 client. Each request opens a TCP connection that belongs to the response
 * until its body is read or the response is closed. Closing the client also closes active connections.
 *
 * <pre>{@code
 * try (HTTPClient client = new HTTPClient();
 *      HTTPResponse response = client.get("http://localhost:8080/users")) {
 *   System.out.println(response.bodyAsString());
 * }
 * }</pre>
 */
public final class HTTPClient implements AutoCloseable {
  private final Set<Connection> connections = new HashSet<>();
  private final HTTPClientConfiguration.Settings settings;
  private boolean closed;

  /** Creates a client with the default configuration. */
  public HTTPClient() {
    this(new HTTPClientConfiguration());
  }

  /**
   * Creates a client with a snapshot of the configuration.
   *
   * @param configuration settings to copy
   * @throws NullPointerException if configuration is null
   */
  public HTTPClient(HTTPClientConfiguration configuration) {
    settings = configuration.snapshot();
  }

  /** Closes active requests and responses. Subsequent execution fails with an I/O error. */
  @Override
  public void close() {
    Set<Connection> active;
    synchronized (connections) {
      closed = true;
      active = Set.copyOf(connections);
    }
    active.forEach(Connection::close);
  }

  /**
   * Prepares a DELETE request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder delete(String url) {
    return request(HTTPMethod.DELETE, url);
  }

  /**
   * Executes a GET request. The caller must read the body or close the response.
   * @param url an absolute HTTP URL
   * @return the response with its final status and headers
   * @throws IllegalArgumentException if the URL is invalid
   * @throws IOException if execution fails or the client is closed
   */
  public HTTPResponse get(String url) throws IOException {
    return request(HTTPMethod.GET, url).execute();
  }

  /**
   * Prepares a HEAD request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder head(String url) {
    return request(HTTPMethod.HEAD, url);
  }

  /**
   * Prepares an OPTIONS request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder options(String url) {
    return request(HTTPMethod.OPTIONS, url);
  }

  /**
   * Prepares a PATCH request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder patch(String url) {
    return request(HTTPMethod.PATCH, url);
  }

  /**
   * Prepares a POST request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder post(String url) {
    return request(HTTPMethod.POST, url);
  }

  /**
   * Prepares a PUT request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder put(String url) {
    return request(HTTPMethod.PUT, url);
  }

  /**
   * Prepares a request for an origin resource. A URL fragment is ignored on the wire.
   *
   * @param method GET, HEAD, POST, PUT, DELETE, PATCH or OPTIONS
   * @param url an absolute HTTP URL without user information
   * @return the request builder
   * @throws IllegalArgumentException if the method or URL is unsupported
   * @throws NullPointerException if an argument is null
   */
  public HTTPRequestBuilder request(HTTPMethod method, String url) {
    return new HTTPRequestBuilder(this, method, URI.create(url));
  }

  HTTPResponse execute(ClientRequest request) throws IOException {
    Connection connection;
    synchronized (connections) {
      if (closed) {
        throw new IOException("HTTP client is closed");
      }
      connection = new Connection(this);
      connections.add(connection);
    }

    boolean handedOff = false;
    try {
      connection.connect(request.uri(), settings);
      RequestWriter.write(request, connection.output());
      HTTPResponse response = ResponseParser.read(request, connection.input(), connection, settings.maxBufferedBodyBytes());
      handedOff = true;
      return response;
    } finally {
      if (!handedOff) {
        connection.close();
      }
    }
  }

  void release(Connection connection) {
    synchronized (connections) {
      connections.remove(connection);
    }
  }
}
