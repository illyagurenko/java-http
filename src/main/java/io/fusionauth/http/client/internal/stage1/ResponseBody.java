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
import java.nio.charset.Charset;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;

import io.fusionauth.http.client.internal.stage4.ContentCoding;
import io.fusionauth.http.io.FixedLengthInputStream;
import io.fusionauth.http.io.PushbackInputStream;

public final class ResponseBody {
  private final AtomicBoolean claimed = new AtomicBoolean();
  private final AtomicBoolean finished = new AtomicBoolean();
  private final List<String> encodings;
  private final InputStream input;
  private final long length;
  private final int maxBytes;
  private final Consumer<Boolean> release;
  private final boolean reusable;
  private final BodyStream stream = new BodyStream();

  ResponseBody(InputStream input, Consumer<Boolean> release, long length, int maxBytes, boolean reusable) {
    this(input, release, length, maxBytes, reusable, List.of());
  }

  ResponseBody(InputStream input, Consumer<Boolean> release, long length, int maxBytes, boolean reusable, List<String> encodings) {
    this.input = input;
    this.release = release;
    this.length = length;
    this.maxBytes = maxBytes;
    this.reusable = reusable;
    this.encodings = List.copyOf(encodings);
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
    try {
      stream.close();
    } catch (IOException ignored) {
      // The lease was already released before decoder cleanup.
    }
  }

  public InputStream stream() {
    if (!claimed.compareAndSet(false, true)) {
      throw new IllegalStateException("HTTP response body has already been consumed or closed");
    }
    return stream;
  }

  public String readString(Supplier<Charset> charset) throws IOException {
    if (!claimed.compareAndSet(false, true)) {
      throw new IOException("HTTP response body has already been consumed or closed");
    }

    try (InputStream stream = this.stream) {
      if (encodings.isEmpty() && length > maxBytes) {
        throw new IOException("HTTP response exceeds the body buffer limit");
      }
      ByteArrayOutputStream content = new ByteArrayOutputStream(Math.min(maxBytes, 8192));
      byte[] buffer = new byte[8192];
      Charset encoding = null;
      int read;
      while ((read = stream.read(buffer, 0, (int) Math.min(buffer.length, (long) maxBytes - content.size() + 1))) != -1) {
        if (read > maxBytes - content.size()) {
          throw new IOException("HTTP response exceeds the body buffer limit");
        }
        if (encoding == null) {
          encoding = charset.get();
        }
        content.write(buffer, 0, read);
      }
      return content.size() == 0 ? "" : content.toString(encoding);
    } catch (IllegalArgumentException e) {
      throw new IOException("Invalid response charset", e);
    }
  }

  private void finish(boolean complete) {
    if (finished.compareAndSet(false, true)) {
      release.accept(complete && reusable);
    }
  }

  private final class BodyStream extends InputStream {
    private final ReentrantLock lock = new ReentrantLock();
    private InputStream decoded;
    private boolean eof;
    private final byte[] single = new byte[1];

    @Override
    public int read() throws IOException {
      lock.lock();
      try {
        return readLocked(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
      } finally {
        lock.unlock();
      }
    }

    @Override
    public int read(byte[] bytes, int offset, int count) throws IOException {
      Objects.checkFromIndexSize(offset, count, bytes.length);
      if (count == 0) {
        return 0;
      }
      lock.lock();
      try {
        return readLocked(bytes, offset, count);
      } finally {
        lock.unlock();
      }
    }

    private int readLocked(byte[] bytes, int offset, int count) throws IOException {
      if (eof) {
        return -1;
      }
      if (finished.get()) {
        throw new IOException("HTTP response body is closed");
      }
      try {
        if (decoded == null) {
          // Transfer framing belongs to the lease. Closing a decoder must not close a reusable socket.
          decoded = ContentCoding.decode(new FilterInputStream(input) {
            @Override
            public void close() {
            }
          }, encodings);
        }
        int read = decoded.read(bytes, offset, count);
        if (read == -1) {
          closeDecoder();
          eof = true;
          finish(true);
        }
        return read;
      } catch (IOException | RuntimeException e) {
        finish(false);
        try {
          closeDecoder();
        } catch (IOException closing) {
          e.addSuppressed(closing);
        }
        throw e;
      }
    }

    @Override
    public void close() throws IOException {
      // Discard the connection first so a peer stalled in read releases the decoder lock.
      finish(false);
      lock.lock();
      try {
        closeDecoder();
      } finally {
        lock.unlock();
      }
    }

    private void closeDecoder() throws IOException {
      if (decoded != null) {
        InputStream stream = decoded;
        decoded = null;
        stream.close();
      }
    }
  }
}
