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
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ProtocolException;
import java.nio.charset.Charset;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

import io.fusionauth.http.io.FixedLengthInputStream;
import io.fusionauth.http.io.PushbackInputStream;
import io.fusionauth.http.util.HTTPTools;

public final class ResponseBody {
  private final AtomicBoolean claimed = new AtomicBoolean();
  private final InputStream input;
  private final long length;
  private final int maxBytes;
  private final Consumer<Boolean> release;
  private final boolean reusable;

  ResponseBody(InputStream input, Consumer<Boolean> release, long length, int maxBytes, boolean reusable) {
    this.input = input;
    this.release = release;
    this.length = length;
    this.maxBytes = maxBytes;
    this.reusable = reusable;
  }

  static InputStream fixedLength(InputStream input, long length) {
    InputStream completeInput = new FilterInputStream(input) {
      private long remaining = length;

      @Override
      public int read(byte[] bytes, int offset, int count) throws IOException {
        // The socket's buffer lives across leases. Keep the shared fixed-length reader from pushing
        // bytes back into a wrapper that would be discarded at the end of this response.
        int read = super.read(bytes, offset, (int) Math.min(count, remaining));
        if (read == -1) {
          throw new EOFException("Incomplete fixed-length HTTP body");
        }
        remaining -= read;
        return read;
      }
    };
    return new FixedLengthInputStream(new PushbackInputStream(completeInput, null), length);
  }

  public void close() {
    claimed.set(true);
    release.accept(false);
  }

  public String readString(Supplier<Charset> charset) throws IOException {
    if (!claimed.compareAndSet(false, true)) {
      throw new IOException("HTTP response body has already been consumed or closed");
    }

    boolean complete = false;
    try {
      if (length > maxBytes) {
        throw new IOException("HTTP response exceeds the body buffer limit");
      }
      ByteArrayOutputStream content = new ByteArrayOutputStream(Math.min(maxBytes, 8192));
      byte[] buffer = new byte[8192];
      int read;
      while ((read = input.read(buffer, 0, (int) Math.min(buffer.length, (long) maxBytes - content.size() + 1))) != -1) {
        if (read > maxBytes - content.size()) {
          throw new IOException("HTTP response exceeds the body buffer limit");
        }
        content.write(buffer, 0, read);
      }
      String decoded = content.size() == 0 ? "" : content.toString(charset.get());
      complete = true;
      return decoded;
    } catch (IllegalArgumentException e) {
      throw new IOException("Invalid response charset", e);
    } finally {
      release.accept(complete && reusable);
    }
  }

  /**
   * The shared chunked decoder cannot distinguish incomplete framing from normal EOF and
   * exposes no metadata limit. This decoder keeps both details within the connection contract.
   */
  static final class Chunked extends InputStream {
    private final InputStream input;
    private long remaining;
    private boolean needEnding;
    private boolean complete;

    Chunked(InputStream input) {
      this.input = input;
    }

    @Override
    public int read() throws IOException {
      byte[] one = new byte[1];
      return read(one, 0, 1) == -1 ? -1 : one[0] & 0xFF;
    }

    @Override
    public int read(byte[] bytes, int offset, int count) throws IOException {
      Objects.checkFromIndexSize(offset, count, bytes.length);
      if (count == 0) {
        return 0;
      }
      if (complete) {
        return -1;
      }
      if (remaining == 0) {
        if (needEnding && !ResponseParser.readLine(input).isEmpty()) {
          throw new ProtocolException("Missing HTTP chunk terminator");
        }
        remaining = chunkLength(ResponseParser.readLine(input));
        if (remaining == 0) {
          ResponseParser.readFields(input, null, ResponseParser.MaxHeaderBytes);
          complete = true;
          return -1;
        }
        needEnding = true;
      }

      int read = input.read(bytes, offset, (int) Math.min(count, remaining));
      if (read == -1) {
        throw new EOFException("Incomplete HTTP chunk data");
      }
      remaining -= read;
      return read;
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
}
