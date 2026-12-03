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
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Connections;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.HTTPValues.Protocols;
import io.fusionauth.http.util.HTTPTools;

final class RequestWriter {
  static boolean isFieldName(String value) {
    return !value.isEmpty() && value.chars().allMatch(RequestWriter::isTokenCharacter);
  }

  static boolean isFieldValue(String value) {
    return value.chars().allMatch(ch -> ch <= 255 && ch != '\n' && HTTPTools.isValueCharacter((byte) ch));
  }

  static boolean isTokenCharacter(int ch) {
    // The shared HTTP token helper omits the backtick from the RFC token grammar.
    return ch == '`' || ch <= 127 && HTTPTools.isTokenCharacter((byte) ch);
  }

  static void write(ClientRequest request, OutputStream output) throws IOException {
    URI uri = request.uri();
    String path = uri.getRawPath();
    StringBuilder head = new StringBuilder()
        .append(request.method().name()).append(' ').append(path.isEmpty() ? "/" : path);
    if (uri.getRawQuery() != null) {
      head.append('?').append(uri.getRawQuery());
    }

    head.append(' ').append(Protocols.HTTTP1_1).append("\r\n");
    String host = ClientRequest.port(uri) == 80 ? uri.getHost() : uri.getHost() + ":" + uri.getPort();
    appendHeader(head, Headers.Host, host);
    appendHeader(head, Headers.Connection, Connections.Close);

    byte[] body = request.body();
    if (body != null || request.method().is(HTTPMethod.POST) || request.method().is(HTTPMethod.PUT) || request.method().is(HTTPMethod.PATCH)) {
      appendHeader(head, Headers.ContentLength, Integer.toString(body == null ? 0 : body.length));
    }
    request.headers().forEach(header -> appendHeader(head, header.getKey(), header.getValue()));
    head.append("\r\n");

    output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
    if (body != null) {
      output.write(body);
    }
    output.flush();
  }

  private static void appendHeader(StringBuilder head, String name, String value) {
    head.append(name).append(": ").append(value).append("\r\n");
  }
}
