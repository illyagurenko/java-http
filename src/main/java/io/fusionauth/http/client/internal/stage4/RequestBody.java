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
import java.io.OutputStream;
import java.net.ProtocolException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

public interface RequestBody {
  default boolean claim() {
    return true;
  }

  default void close() {
  }

  default String contentType() {
    return null;
  }

  long length() throws IOException;

  default boolean repeatable() {
    return true;
  }

  void writeTo(OutputStream output, long length) throws IOException;

  static RequestBody bytes(byte[] bytes) {
    return new RequestBody() {
      @Override
      public long length() {
        return bytes.length;
      }

      @Override
      public void writeTo(OutputStream output, long length) throws IOException {
        output.write(bytes);
      }
    };
  }

  static RequestBody file(Path file) {
    Objects.requireNonNull(file, "file");
    return new RequestBody() {
      @Override
      public long length() throws IOException {
        return Files.size(file);
      }

      @Override
      public void writeTo(OutputStream output, long length) throws IOException {
        try (InputStream input = Files.newInputStream(file)) {
          transfer(input, output, length);
        }
      }
    };
  }

  static RequestBody stream(InputStream input, long length) {
    Objects.requireNonNull(input, "stream");
    if (length < -1) {
      throw new IllegalArgumentException("Expected a non-negative body length or -1");
    }
    return new RequestBody() {
      private final AtomicBoolean claimed = new AtomicBoolean();
      private final AtomicBoolean closed = new AtomicBoolean();

      @Override
      public boolean claim() {
        return claimed.compareAndSet(false, true);
      }

      @Override
      public void close() {
        if (closed.compareAndSet(false, true)) {
          try {
            input.close();
          } catch (IOException | RuntimeException ignored) {
            // Closing a source must not prevent release of the connection or mask an exchange failure.
          }
        }
      }

      @Override
      public long length() {
        return length;
      }

      @Override
      public boolean repeatable() {
        return false;
      }

      @Override
      public void writeTo(OutputStream output, long length) throws IOException {
        transfer(input, output, length);
      }
    };
  }

  private static void transfer(InputStream input, OutputStream output, long length) throws IOException {
    if (length == -1) {
      input.transferTo(output);
      return;
    }
    byte[] buffer = new byte[16 * 1024];
    long remaining = length;
    while (remaining > 0) {
      int count = input.read(buffer, 0, (int) Math.min(buffer.length, remaining));
      if (count < 0) {
        throw new EOFException("Request body ended before its declared length");
      }
      output.write(buffer, 0, count);
      remaining -= count;
    }
    if (input.read() != -1) {
      throw new ProtocolException("Request body exceeds its declared length");
    }
  }
}
