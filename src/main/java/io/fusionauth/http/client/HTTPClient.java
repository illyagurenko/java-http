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
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.client.internal.stage2.ExchangeExecutor;
import io.fusionauth.http.client.internal.stage2.Transport;

/**
 * Thread-safe HTTP/1.1 client with HTTP and HTTPS support. Requests use virtual threads and a shared pool of TCP connections.
 * The caller owns each delivered response and must close it or consume its body. Closing the client cancels outstanding
 * requests and closes idle and active connections.
 *
 * <p>Transport and protocol failures are reported as {@link IOException}. Phase timeouts use
 * {@link java.net.SocketTimeoutException}; TLS failures use {@link javax.net.ssl.SSLException}.
 * Asynchronous requests complete exceptionally with the corresponding cause. Cancelling an unfinished future aborts
 * its exchange. Once a response is delivered, close that response to abandon its body.
 *
 * <pre>{@code
 * try (HTTPClient client = new HTTPClient();
 *      HTTPResponse response = client.get("https://localhost:8443/users")) {
 *   System.out.println(response.bodyAsString());
 * }
 * }</pre>
 */
public final class HTTPClient implements AutoCloseable {
  private final CookieStore cookieStore;
  private final ExchangeExecutor executor;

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
    var settings = configuration.snapshot();
    cookieStore = settings.cookieStore();
    executor = new ExchangeExecutor(settings, this::response);
  }

  HTTPClient(HTTPClientConfiguration configuration, Supplier<Transport> transportFactory) {
    var settings = configuration.snapshot();
    cookieStore = settings.cookieStore();
    executor = new ExchangeExecutor(settings, transportFactory, this::response);
  }

  /** Closes active requests and responses. Subsequent execution fails with an I/O error. */
  @Override
  public void close() {
    executor.close();
  }

  /**
   * Returns this client's cookie store. A request's explicit Cookie header replaces automatic cookies for that hop.
   * @return the active store, which may be shared if it was supplied in the configuration
   */
  public CookieStore cookieStore() {
    return cookieStore;
  }

  /**
   * Prepares a DELETE request.
   * @param url an absolute HTTP or HTTPS URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder delete(String url) {
    return request(HTTPMethod.DELETE, url);
  }

  /**
   * Executes a GET request. The caller must read the body or close the response.
   * @param url an absolute HTTP or HTTPS URL
   * @return the response with its final status and headers
   * @throws IllegalArgumentException if the URL is invalid
   * @throws IOException if execution fails, including timeouts and TLS errors, or the client is closed
   */
  public HTTPResponse get(String url) throws IOException {
    return request(HTTPMethod.GET, url).execute();
  }

  /**
   * Schedules a GET request on a virtual thread. Read or close the delivered response.
   * Cancelling the returned future before completion abandons the request and its connection.
   *
   * @param url an absolute HTTP or HTTPS URL
   * @return a future completed after final headers are received or completed exceptionally if execution fails
   * @throws IllegalArgumentException if the URL is invalid
   */
  public CompletableFuture<HTTPResponse> getAsync(String url) {
    return request(HTTPMethod.GET, url).executeAsync();
  }

  /**
   * Prepares a HEAD request.
   * @param url an absolute HTTP or HTTPS URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder head(String url) {
    return request(HTTPMethod.HEAD, url);
  }

  /**
   * Prepares an OPTIONS request.
   * @param url an absolute HTTP or HTTPS URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder options(String url) {
    return request(HTTPMethod.OPTIONS, url);
  }

  /**
   * Prepares a PATCH request.
   * @param url an absolute HTTP or HTTPS URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder patch(String url) {
    return request(HTTPMethod.PATCH, url);
  }

  /**
   * Prepares a POST request.
   * @param url an absolute HTTP or HTTPS URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder post(String url) {
    return request(HTTPMethod.POST, url);
  }

  /**
   * Prepares a PUT request.
   * @param url an absolute HTTP or HTTPS URL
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
   * @param url an absolute HTTP or HTTPS URL without user information
   * @return the request builder
   * @throws IllegalArgumentException if the method or URL is unsupported
   * @throws NullPointerException if an argument is null
   */
  public HTTPRequestBuilder request(HTTPMethod method, String url) {
    return new HTTPRequestBuilder(this, method, URI.create(url));
  }

  HTTPResponse execute(ClientRequest request) throws IOException {
    return executor.execute(request);
  }

  CompletableFuture<HTTPResponse> executeAsync(ClientRequest request) {
    return executor.executeAsync(request);
  }

  private HTTPResponse response(URI uri, ResponseParser.Result parsed) {
    if (!parsed.proxyResponse()) {
      cookieStore.receive(uri, parsed.headers().getOrDefault(Headers.SetCookie, List.of()));
    }
    return new HTTPResponse(uri, parsed.statusCode(), parsed.headers(), parsed.body());
  }
}
