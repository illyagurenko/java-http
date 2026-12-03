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

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.HTTPValues.Protocols;
import io.fusionauth.http.HTTPValues.TransferEncodings;
import io.fusionauth.http.client.internal.stage4.ContentCoding;
import io.fusionauth.http.client.internal.stage4.RequestBody;
import io.fusionauth.http.util.HTTPTools;

public final class RequestWriter {
  private RequestWriter() {
  }

  public static boolean isFieldName(String value) {
    return !value.isEmpty() && value.chars().allMatch(RequestWriter::isTokenCharacter);
  }

  public static boolean isFieldValue(String value) {
    return value.chars().allMatch(ch -> ch <= 255 && ch != '\n' && HTTPTools.isValueCharacter((byte) ch));
  }

  public static boolean isTokenCharacter(int ch) {
    // The shared HTTP token helper omits the backtick from the RFC token grammar.
    return ch == '`' || ch <= 127 && HTTPTools.isTokenCharacter((byte) ch);
  }

  public static String originTarget(URI uri) {
    String path = uri.getRawPath();
    return (path.isEmpty() ? "/" : path) + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
  }

  public static void write(ClientRequest request, OutputStream output) throws IOException {
    write(request, originTarget(request.uri()), output);
  }

  public static void write(ClientRequest request, String target, OutputStream output) throws IOException {
    URI uri = request.uri();
    StringBuilder head = new StringBuilder().append(request.method().name()).append(' ').append(target);
    head.append(' ').append(Protocols.HTTTP1_1).append("\r\n");
    String authority = uri.getRawAuthority();
    if (target.startsWith("/")) {
      authority = ClientRequest.port(uri) == ClientRequest.defaultPort(uri) ? uri.getHost() : uri.getHost() + ":" + uri.getPort();
    }
    appendHeader(head, Headers.Host, authority);

    RequestBody body = request.body();
    long length = body == null ? 0 : body.length();
    String compression = body == null ? null : request.compression();
    String contentType = body == null ? null : body.contentType();
    if (length == -1 || compression != null) {
      appendHeader(head, Headers.TransferEncoding, TransferEncodings.Chunked);
    } else if (body != null || request.method().is(HTTPMethod.POST) || request.method().is(HTTPMethod.PUT) || request.method().is(HTTPMethod.PATCH)) {
      appendHeader(head, Headers.ContentLength, Long.toString(length));
    }
    if (compression != null) {
      appendHeader(head, Headers.ContentEncoding, compression);
    }
    if (contentType != null) {
      appendHeader(head, Headers.ContentType, contentType);
    }
    request.headers().stream()
        .filter(field -> compression == null || !field.getKey().equalsIgnoreCase(Headers.ContentEncoding))
        .filter(field -> contentType == null || !field.getKey().equalsIgnoreCase(Headers.ContentType))
        .forEach(field -> appendHeader(head, field.getKey(), field.getValue()));
    head.append("\r\n");

    output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
    if (body != null) {
      ContentCoding.write(body, length, compression, output);
    }
    output.flush();
  }

  private static void appendHeader(StringBuilder head, String name, String value) {
    head.append(name).append(": ").append(value).append("\r\n");
  }
}
