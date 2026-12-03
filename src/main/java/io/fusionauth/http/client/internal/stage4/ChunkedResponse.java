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

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.io.ChunkedInputStream;
import io.fusionauth.http.io.PushbackInputStream;
import io.fusionauth.http.util.HTTPTools;

/**
 * Validates wire metadata before presenting canonical, bounded chunk framing to the shared decoder.
 * Chunk data goes directly from the wire into the decoder's buffer.
 */
public final class ChunkedResponse extends InputStream {
  private static final byte[] Ending = "\r\n".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] Terminal = "0\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

  private final InputStream wire;
  private final byte[] single = new byte[1];
  private byte[] framing = Ending;
  private int framingIndex = Ending.length;
  private long wireRemaining;
  private int segmentRemaining;
  private boolean wireChunkStarted;
  private boolean endSegment;
  private boolean terminal;

  private ChunkedResponse(InputStream wire) {
    this.wire = wire;
  }

  public static InputStream decode(InputStream wire) {
    return new ChunkedInputStream(new PushbackInputStream(new ChunkedResponse(wire), null), 8192);
  }

  @Override
  public int read() throws IOException {
    return read(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
  }

  @Override
  public int read(byte[] bytes, int offset, int count) throws IOException {
    Objects.checkFromIndexSize(offset, count, bytes.length);
    if (count == 0) {
      return 0;
    }
    if (framingIndex == framing.length) {
      if (terminal) {
        return -1;
      }
      if (segmentRemaining > 0) {
        int read = wire.read(bytes, offset, Math.min(count, segmentRemaining));
        if (read == -1) {
          throw new EOFException("Incomplete HTTP chunk data");
        }
        wireRemaining -= read;
        segmentRemaining -= read;
        return read;
      }
      advanceFraming();
    }
    int length = Math.min(count, framing.length - framingIndex);
    System.arraycopy(framing, framingIndex, bytes, offset, length);
    framingIndex += length;
    return length;
  }

  private void advanceFraming() throws IOException {
    framingIndex = 0;
    if (endSegment) {
      framing = Ending;
      endSegment = false;
      return;
    }
    if (wireRemaining == 0) {
      if (wireChunkStarted && !ResponseParser.readLine(wire).isEmpty()) {
        throw new ProtocolException("Missing HTTP chunk terminator");
      }
      wireRemaining = chunkLength(ResponseParser.readLine(wire));
      if (wireRemaining == 0) {
        ResponseParser.readTrailers(wire);
        framing = Terminal;
        terminal = true;
        return;
      }
      wireChunkStarted = true;
    }
    segmentRemaining = (int) Math.min(Integer.MAX_VALUE, wireRemaining);
    framing = (Integer.toHexString(segmentRemaining) + "\r\n").getBytes(StandardCharsets.US_ASCII);
    endSegment = true;
  }

  private static long chunkLength(String line) throws IOException {
    int end = 0;
    while (end < line.length() && line.charAt(end) <= 127 && HTTPTools.isHexadecimalCharacter((byte) line.charAt(end))) {
      end++;
    }
    if (end == 0 || !validExtensions(line, end)) {
      throw new ProtocolException("Invalid HTTP chunk size or extension");
    }
    try {
      return Long.parseLong(line, 0, end, 16);
    } catch (NumberFormatException e) {
      throw new ProtocolException("HTTP chunk size is too large");
    }
  }

  private static int skipWhitespace(String line, int index) {
    while (index < line.length() && (line.charAt(index) == ' ' || line.charAt(index) == '\t')) {
      index++;
    }
    return index;
  }

  private static int tokenEnd(String line, int index) {
    while (index < line.length() && RequestWriter.isTokenCharacter(line.charAt(index))) {
      index++;
    }
    return index;
  }

  private static boolean validExtensions(String line, int index) {
    while (index < line.length()) {
      index = skipWhitespace(line, index);
      if (index == line.length() || line.charAt(index++) != ';') {
        return false;
      }
      int nameStart = skipWhitespace(line, index);
      index = tokenEnd(line, nameStart);
      if (index == nameStart) {
        return false;
      }

      int equals = skipWhitespace(line, index);
      if (equals < line.length() && line.charAt(equals) == '=') {
        int start = skipWhitespace(line, equals + 1);
        if (start == line.length()) {
          return false;
        }
        index = line.charAt(start) == '"' ? quotedEnd(line, start + 1) : tokenEnd(line, start);
        if (index <= start) {
          return false;
        }
      }
    }
    return true;
  }

  private static int quotedEnd(String line, int index) {
    while (index < line.length()) {
      char ch = line.charAt(index++);
      if (ch == '"') {
        return index;
      }
      if (ch == '\\' && index < line.length()) {
        ch = line.charAt(index++);
      }
      if (!HTTPTools.isValueCharacter((byte) ch) || ch == '\n') {
        return -1;
      }
    }
    return -1;
  }
}
