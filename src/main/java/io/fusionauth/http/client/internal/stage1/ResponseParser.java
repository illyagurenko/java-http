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

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Connections;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.HTTPValues.Protocols;
import io.fusionauth.http.HTTPValues.TransferEncodings;
import io.fusionauth.http.client.internal.stage4.ChunkedResponse;
import io.fusionauth.http.util.HTTPTools;

public final class ResponseParser {
  static final int MaxHeaderBytes = 64 * 1024;
  private static final int MaxLineBytes = 8 * 1024;
  private static final int MaxInformationalResponses = 16;

  private ResponseParser() {
  }

  public static Result read(HTTPMethod method, InputStream input, Consumer<Boolean> release, int maxBodyBytes) throws IOException {
    return readBody(method, readHead(input), input, release, maxBodyBytes, false);
  }

  public static Head readHead(InputStream input) throws IOException {
    for (int informational = 0; ; informational++) {
      String statusLine = readLine(input);
      int status = statusCode(statusLine);
      Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
      readFields(input, headers, MaxHeaderBytes - statusLine.length() - 2);

      if (status == 101) {
        throw new ProtocolException("HTTP protocol switching is unsupported");
      }
      if (status < 200) {
        if (informational >= MaxInformationalResponses) {
          throw new ProtocolException("Too many informational HTTP responses");
        }
        continue;
      }

      headers.replaceAll((name, values) -> List.copyOf(values));
      return new Head(status, Collections.unmodifiableMap(headers), statusLine.startsWith(Protocols.HTTTP1_1));
    }
  }

  public static Result readBody(HTTPMethod method, Head head, InputStream input, Consumer<Boolean> release,
                                int maxBodyBytes, boolean proxyResponse) throws IOException {
    int status = head.statusCode();
    Map<String, List<String>> headers = head.headers();
    List<String> encodings = headers.get(Headers.TransferEncoding);
    List<String> lengths = headers.get(Headers.ContentLength);
    if (encodings != null && lengths != null) {
      throw new ProtocolException("Response has both Transfer-Encoding and Content-Length");
    }

    boolean reusable = !proxyResponse && head.http11() && !connectionClose(headers.get(Headers.Connection));
    List<String> codings = headers.getOrDefault(Headers.ContentEncoding, List.of());
    ResponseBody body;
    if (method.is(HTTPMethod.HEAD) || status == 204 || status == 304) {
      body = new ResponseBody(InputStream.nullInputStream(), release, 0, maxBodyBytes, reusable);
      release.accept(reusable);
    } else if (encodings != null) {
      if (!head.http11() || encodings.size() != 1 || !TransferEncodings.Chunked.equalsIgnoreCase(encodings.getFirst())) {
        throw new ProtocolException("Unsupported HTTP transfer encoding");
      }
      body = new ResponseBody(ChunkedResponse.decode(input), release, -1, maxBodyBytes, reusable, codings);
    } else if (lengths != null) {
      long length = contentLength(lengths);
      body = new ResponseBody(ResponseBody.fixedLength(input, length), release, length, maxBodyBytes, reusable, codings);
      if (length == 0 && codings.isEmpty()) {
        release.accept(reusable);
      }
    } else {
      body = new ResponseBody(input, release, -1, maxBodyBytes, false, codings);
    }
    return new Result(status, headers, body, proxyResponse);
  }

  public record Head(int statusCode, Map<String, List<String>> headers, boolean http11) {
  }

  public record Result(int statusCode, Map<String, List<String>> headers, ResponseBody body, boolean proxyResponse) {
  }

  private static boolean connectionClose(List<String> values) {
    if (values != null) {
      for (String value : values) {
        for (String token : value.split(",")) {
          if (Connections.Close.equalsIgnoreCase(token.trim())) {
            return true;
          }
        }
      }
    }
    return false;
  }

  static void readFields(InputStream input, Map<String, List<String>> fields, int remainingBytes) throws IOException {
    while (true) {
      String line = readLine(input);
      remainingBytes -= line.length() + 2;
      if (remainingBytes < 0) {
        throw new ProtocolException("HTTP header or trailer block is too large");
      }
      if (line.isEmpty()) {
        return;
      }

      int colon = line.indexOf(':');
      if (colon < 1 || !RequestWriter.isFieldName(line.substring(0, colon)) || !RequestWriter.isFieldValue(line.substring(colon + 1))) {
        throw new ProtocolException("Malformed HTTP field");
      }
      if (fields != null) {
        fields.computeIfAbsent(line.substring(0, colon), ignored -> new ArrayList<>()).add(line.substring(colon + 1).trim());
      }
    }
  }

  public static void readTrailers(InputStream input) throws IOException {
    readFields(input, null, MaxHeaderBytes);
  }

  public static String readLine(InputStream input) throws IOException {
    ByteArrayOutputStream line = new ByteArrayOutputStream(128);
    int ch;
    while ((ch = input.read()) != -1) {
      if (ch == '\r') {
        int next = input.read();
        if (next == -1) {
          throw new EOFException("Incomplete HTTP line ending");
        }
        if (next == '\n') {
          return line.toString(StandardCharsets.ISO_8859_1);
        }
        throw new ProtocolException("Invalid HTTP line ending");
      }
      if (ch == '\n' || line.size() >= MaxLineBytes) {
        throw new ProtocolException("Invalid or oversized HTTP line");
      }
      line.write(ch);
    }
    throw new EOFException("Incomplete HTTP line");
  }

  private static long contentLength(List<String> values) throws IOException {
    long length = -1;
    for (String value : values) {
      for (String element : value.split(",", -1)) {
        String digits = element.trim();
        if (digits.isEmpty() || !digits.chars().allMatch(ch -> ch <= 127 && HTTPTools.isDigitCharacter((byte) ch))) {
          throw new ProtocolException("Invalid Content-Length");
        }

        long parsed;
        try {
          parsed = Long.parseLong(digits);
        } catch (NumberFormatException e) {
          throw new ProtocolException("Content-Length is too large");
        }
        if (length != -1 && length != parsed) {
          throw new ProtocolException("Conflicting Content-Length values");
        }
        length = parsed;
      }
    }
    return length;
  }

  private static int statusCode(String line) throws IOException {
    if (line.length() < 12 ||
        !(line.startsWith(Protocols.HTTTP1_1 + " ") || line.startsWith(Protocols.HTTTP1_0 + " ")) ||
        (line.length() > 12 && (line.charAt(12) != ' ' || !RequestWriter.isFieldValue(line.substring(13))))) {
      throw new ProtocolException("Malformed HTTP status line");
    }
    String code = line.substring(9, 12);
    if (!code.chars().allMatch(ch -> ch <= 127 && HTTPTools.isDigitCharacter((byte) ch))) {
      throw new ProtocolException("Invalid HTTP status code");
    }
    int status = Integer.parseInt(code);
    if (status < 100 || status > 599) {
      throw new ProtocolException("Invalid HTTP status code");
    }
    return status;
  }
}
