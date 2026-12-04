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
package io.fusionauth.http.client.internal.stage2;

import java.io.IOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

final class WriteTimeoutStream extends OutputStream {
  private static final int MaxWriteBytes = 16 * 1024;

  private final Connection connection;
  private final ScheduledExecutorService scheduler;
  private final int timeoutMillis;

  WriteTimeoutStream(Connection connection, ScheduledExecutorService scheduler, int timeoutMillis) {
    this.connection = connection;
    this.scheduler = scheduler;
    this.timeoutMillis = timeoutMillis;
  }

  @Override
  public void flush() throws IOException {
    timedWrite(connection.output()::flush);
  }

  @Override
  public void write(int value) throws IOException {
    timedWrite(() -> connection.output().write(value));
  }

  @Override
  public void write(byte[] bytes, int offset, int count) throws IOException {
    Objects.checkFromIndexSize(offset, count, bytes.length);
    int end = offset + count;
    for (int position = offset; position < end; ) {
      int start = position;
      int size = Math.min(end - position, MaxWriteBytes);
      timedWrite(() -> connection.output().write(bytes, start, size));
      position += size;
    }
  }

  private void timedWrite(Write write) throws IOException {
    // The timer and the writer compete only for this write. A completed write cannot close a later lease.
    AtomicBoolean pending = new AtomicBoolean(true);
    var timer = scheduler.schedule(() -> {
      if (pending.compareAndSet(true, false)) {
        connection.close();
      }
    }, timeoutMillis, TimeUnit.MILLISECONDS);

    IOException failure = null;
    boolean finishedInTime;
    try {
      write.run();
    } catch (IOException e) {
      failure = e;
    } finally {
      finishedInTime = pending.compareAndSet(true, false);
      timer.cancel(false);
    }
    if (!finishedInTime) {
      SocketTimeoutException timeout = new SocketTimeoutException("Timed out writing the HTTP request");
      if (failure != null) {
        timeout.initCause(failure);
      }
      throw timeout;
    }
    if (failure != null) {
      throw failure;
    }
  }

  @FunctionalInterface
  private interface Write {
    void run() throws IOException;
  }
}
