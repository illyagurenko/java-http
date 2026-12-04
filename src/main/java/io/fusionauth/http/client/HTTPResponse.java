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
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.internal.stage1.ResponseBody;
import io.fusionauth.http.util.HTTPTools;

/**
 * Final HTTP response with immutable status and headers. Choose one body consumption method and one reader.
 * Reading to EOF releases the connection. Closing the response also closes its body stream and discards an unfinished exchange.
 * Status and headers remain available after closing.
 */
public final class HTTPResponse implements AutoCloseable {
  private final ResponseBody body;
  private final Map<String, List<String>> headers;
  private final int statusCode;
  private final URI uri;

  HTTPResponse(URI uri, int statusCode, Map<String, List<String>> headers, ResponseBody body) {
    this.uri = uri;
    this.statusCode = statusCode;
    this.headers = headers;
    this.body = body;
  }

  /**
   * Reads the body once, within the configured byte limit, and releases the connection.
   * The charset comes from Content-Type and defaults to UTF-8.
   *
   * @return the decoded body, or an empty string for a response without a body
   * @throws IOException if the body is closed, exceeds the limit, is incomplete or declares an invalid charset
   */
  public String bodyAsString() throws IOException {
    return body.readString(this::charset);
  }

  /**
   * Claims this response's decoded body stream. The caller must close the stream or this response.
   * @return the stream, whose first read may initialize the content decoder
   * @throws IllegalStateException if the body has already been claimed or closed
   */
  public InputStream bodyAsStream() {
    return body.stream();
  }

  /** Discards an unfinished body and its connection. Repeated closes have no effect. */
  @Override
  public void close() {
    body.close();
  }

  /**
   * Looks up the first value of a header by a case-insensitive name.
   * @param name the header name
   * @return the first value, if present
   */
  public Optional<String> header(String name) {
    return Optional.ofNullable(headers.get(name)).map(List::getFirst);
  }

  /**
   * Returns the response header fields as received, excluding trailers.
   * @return an immutable map with case-insensitive names and separate values for repeated fields
   */
  public Map<String, List<String>> headers() {
    return headers;
  }

  /**
   * Streams the decoded body to a temporary file beside the destination, then replaces the destination
   * after the complete body has been received. The response body is closed by this method.
   * @param destination the destination file
   * @return the number of decoded bytes saved
   * @throws IOException if the body cannot be read or the file cannot be saved
   * @throws IllegalStateException if the body has already been claimed or closed
   * @throws NullPointerException if destination is null
   */
  public long saveBody(Path destination) throws IOException {
    Path target = destination.toAbsolutePath();
    try (InputStream input = bodyAsStream()) {
      Path temporary = Files.createTempFile(target.getParent(), ".java-http-", ".part");
      try {
        long count;
        try (var output = Files.newOutputStream(temporary)) {
          count = input.transferTo(output);
        }
        try {
          Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException ignored) {
          Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return count;
      } catch (IOException | RuntimeException failure) {
        try {
          Files.deleteIfExists(temporary);
        } catch (IOException cleanup) {
          failure.addSuppressed(cleanup);
        }
        throw failure;
      }
    }
  }

  /**
   * Returns the final response status.
   * @return the HTTP status code
   */
  public int statusCode() {
    return statusCode;
  }

  /**
   * Returns the request URI.
   * @return the URI associated with this response
   */
  public URI uri() {
    return uri;
  }

  private Charset charset() {
    return header(Headers.ContentType)
        .map(HTTPTools::parseHeaderValue)
        .flatMap(value -> value.parameters().entrySet().stream()
            .filter(entry -> entry.getKey().equalsIgnoreCase("charset"))
            .map(Map.Entry::getValue)
            .findFirst())
        .map(Charset::forName)
        .orElse(StandardCharsets.UTF_8);
  }
}
