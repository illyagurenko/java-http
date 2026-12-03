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
package io.fusionauth.http.client.internal.stage4;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.internal.stage1.RequestWriter;

public final class MultipartBody implements RequestBody {
  private final String boundary = UUID.randomUUID().toString();
  private final List<Part> parts;

  public MultipartBody(List<Part> parts) {
    this.parts = List.copyOf(parts);
  }

  @Override
  public String contentType() {
    return "multipart/form-data; boundary=" + boundary;
  }

  @Override
  public long length() {
    return -1;
  }

  @Override
  public void writeTo(OutputStream output, long length) throws IOException {
    for (Part part : parts) {
      String head = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + part.name() + "\"";
      if (part.filename() != null) {
        head += "; filename=\"" + part.filename() + "\"";
      }
      ascii(output, head + "\r\n" + Headers.ContentType + ": " + part.contentType() + "\r\n\r\n");
      part.body().writeTo(output, part.body().length());
      ascii(output, "\r\n");
    }
    ascii(output, "--" + boundary + "--\r\n");
  }

  public static String parameter(String value) {
    if (value.isEmpty() || value.codePoints().anyMatch(Character::isISOControl) ||
        !StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
      throw new IllegalArgumentException("Invalid multipart name or filename");
    }
    StringBuilder encoded = new StringBuilder();
    for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
      if (b < 0 || b == '"' || b == '\\' || b == '%') {
        encoded.append('%').append(HexFormat.of().withUpperCase().toHexDigits(b));
      } else {
        encoded.append((char) b);
      }
    }
    return encoded.toString();
  }

  public static String mediaType(String value) {
    if (value.isBlank() || !RequestWriter.isFieldValue(value) ||
        value.chars().anyMatch(ch -> ch > 126 || ch < 32)) {
      throw new IllegalArgumentException("Invalid multipart content type");
    }
    return value;
  }

  private static void ascii(OutputStream output, String value) throws IOException {
    output.write(value.getBytes(StandardCharsets.US_ASCII));
  }

  public record Part(String name, String filename, String contentType, RequestBody body) {
  }
}
