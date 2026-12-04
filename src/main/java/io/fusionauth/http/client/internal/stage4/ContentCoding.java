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

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ProtocolException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.InflaterInputStream;

import io.fusionauth.http.HTTPValues.ContentEncodings;
import io.fusionauth.http.io.ChunkedOutputStream;
import io.fusionauth.http.io.FastByteArrayOutputStream;

public final class ContentCoding {
  public static final String Accepted = ContentEncodings.Gzip + ", " + ContentEncodings.Deflate;
  private static final int MaxLayers = 8;
  private static final int ChunkBytes = 8192;

  private ContentCoding() {
  }

  public static String requestEncoding(String name) {
    String coding = Objects.requireNonNull(name, "encoding").toLowerCase(Locale.ROOT);
    if (!coding.equals(ContentEncodings.Gzip) && !coding.equals(ContentEncodings.Deflate)) {
      throw new IllegalArgumentException("Expected gzip or deflate");
    }
    return coding;
  }

  public static InputStream decode(InputStream framed, List<String> encodings) throws IOException {
    List<String> codings = new ArrayList<>();
    for (String line : encodings) {
      for (String element : line.split(",", -1)) {
        String coding = element.trim().toLowerCase(Locale.ROOT);
        switch (coding) {
          case ContentEncodings.Gzip, ContentEncodings.XGzip, ContentEncodings.Deflate -> codings.add(coding);
          case "identity" -> {
          }
          default -> throw new ProtocolException("Unsupported HTTP content encoding: " + coding);
        }
        if (codings.size() > MaxLayers) {
          throw new ProtocolException("Too many HTTP content encodings");
        }
      }
    }

    InputStream decoded = framed;
    try {
      for (String coding : codings.reversed()) {
        InputStream source = new StickyFailure(decoded);
        InputStream decoder = coding.equals(ContentEncodings.Deflate) ? new StrictInflater(source) :
            new GZIPInputStream(new FilterInputStream(source) {
              @Override
              public int available() throws IOException {
                // Let GZIPInputStream probe for a concatenated member even on a network stream.
                return Math.max(1, super.available());
              }
            });
        decoded = new CheckedEnd(decoder, source);
      }
      return decoded;
    } catch (IOException | RuntimeException e) {
      try {
        decoded.close();
      } catch (IOException closing) {
        e.addSuppressed(closing);
      }
      throw e;
    }
  }

  public static void write(RequestBody body, long length, String encoding, OutputStream output) throws IOException {
    if (length >= 0 && encoding == null) {
      body.writeTo(output, length);
      return;
    }
    var chunks = new ChunkedOutputStream(nonClosing(output), new byte[ChunkBytes],
        new FastByteArrayOutputStream(ChunkBytes + 32, ChunkBytes));
    OutputStream sink = new OutputStream() {
      private final byte[] scratch = new byte[ChunkBytes];

      @Override
      public void write(int value) throws IOException {
        scratch[0] = (byte) value;
        chunks.write(scratch, 0, 1);
      }

      @Override
      public void write(byte[] bytes, int offset, int count) throws IOException {
        Objects.checkFromIndexSize(offset, count, bytes.length);
        if (offset == 0) {
          chunks.write(bytes, 0, count);
        } else {
          // The shared writer treats its third argument as an end index; always send from zero.
          for (int position = offset, end = offset + count; position < end; ) {
            int copied = Math.min(end - position, scratch.length);
            System.arraycopy(bytes, position, scratch, 0, copied);
            chunks.write(scratch, 0, copied);
            position += copied;
          }
        }
      }
    };
    writeEntity(body, length, encoding, sink);
    chunks.close();
  }

  public static void writeEntity(RequestBody body, long length, String encoding, OutputStream output) throws IOException {
    if (encoding == null) {
      body.writeTo(output, length);
      return;
    }
    try (OutputStream codec = encoding.equals(ContentEncodings.Gzip) ? new GZIPOutputStream(nonClosing(output)) :
        new DeflaterOutputStream(nonClosing(output))) {
      body.writeTo(codec, length);
    }
  }

  private static OutputStream nonClosing(OutputStream output) {
    return new FilterOutputStream(output) {
      @Override
      public void write(byte[] bytes, int offset, int count) throws IOException {
        out.write(bytes, offset, count);
      }

      @Override
      public void close() {
      }
    };
  }

  private static final class CheckedEnd extends FilterInputStream {
    private final InputStream source;
    private boolean complete;

    CheckedEnd(InputStream decoder, InputStream source) {
      super(decoder);
      this.source = source;
    }

    @Override
    public int read(byte[] bytes, int offset, int count) throws IOException {
      if (count == 0) {
        return 0;
      }
      if (complete) {
        return -1;
      }
      int read = super.read(bytes, offset, count);
      if (read == -1) {
        if (source.read() != -1) {
          throw new ProtocolException("Unexpected bytes after HTTP content encoding");
        }
        complete = true;
      }
      return read;
    }

    @Override
    public int read() throws IOException {
      byte[] single = new byte[1];
      return read(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
    }
  }

  /**
   * GZIPInputStream can probe the next member and interpret an IOException as the end of the sequence.
   * Keep source failures visible when CheckedEnd verifies the underlying framing.
   */
  private static final class StickyFailure extends FilterInputStream {
    private final byte[] single = new byte[1];
    private IOException failure;

    StickyFailure(InputStream input) {
      super(input);
    }

    @Override
    public int read() throws IOException {
      return read(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
    }

    @Override
    public int read(byte[] bytes, int offset, int count) throws IOException {
      if (failure != null) {
        throw failure;
      }
      try {
        return super.read(bytes, offset, count);
      } catch (IOException e) {
        failure = e;
        throw e;
      }
    }

    @Override
    public long skip(long count) throws IOException {
      byte[] buffer = new byte[(int) Math.min(8192, Math.max(0, count))];
      long remaining = count;
      while (remaining > 0) {
        int read = read(buffer, 0, (int) Math.min(remaining, buffer.length));
        if (read == -1) {
          break;
        }
        remaining -= read;
      }
      return count - remaining;
    }
  }

  private static final class StrictInflater extends InflaterInputStream {
    StrictInflater(InputStream input) {
      super(input);
    }

    @Override
    public int read(byte[] bytes, int offset, int count) throws IOException {
      int read = super.read(bytes, offset, count);
      if (read == -1 && (!inf.finished() || inf.getRemaining() != 0)) {
        throw new ProtocolException("Invalid end of deflate HTTP content");
      }
      return read;
    }
  }
}
