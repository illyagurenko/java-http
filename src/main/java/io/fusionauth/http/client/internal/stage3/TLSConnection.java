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
package io.fusionauth.http.client.internal.stage3;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.CancelledKeyException;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.ClosedSelectorException;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;

import io.fusionauth.http.client.internal.stage2.ClientSettings;
import io.fusionauth.http.client.internal.stage2.Route;
import io.fusionauth.http.client.internal.stage2.Transport;
import io.fusionauth.http.client.internal.stage5.ProxyHandler;

/** Adapts the client transport streams to a TLS engine and a nonblocking TCP channel. */
public final class TLSConnection implements Transport {
  private final AtomicBoolean closed = new AtomicBoolean();
  private final ReentrantLock ioLock = new ReentrantLock();
  private volatile SocketChannel channel;
  private volatile Selector selector;
  private volatile FutureTask<Void> tasks;
  private SelectionKey key;
  private TLSStream tls;
  private ClientSettings settings;
  private boolean established;

  private final InputStream input = new InputStream() {
    @Override
    public int read() throws IOException {
      byte[] single = new byte[1];
      return read(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
    }

    @Override
    public int read(byte[] bytes, int offset, int length) throws IOException {
      Objects.checkFromIndexSize(offset, length, bytes.length);
      if (length == 0) {
        return 0;
      }
      ioLock.lock();
      try {
        ensureOpen();
        return tls.read(ByteBuffer.wrap(bytes, offset, length), deadline(settings.readTimeoutMillis()));
      } catch (IOException e) {
        abort();
        throw e;
      } finally {
        ioLock.unlock();
      }
    }
  };

  private final OutputStream output = new OutputStream() {
    @Override
    public void write(int value) throws IOException {
      write(new byte[]{(byte) value}, 0, 1);
    }

    @Override
    public void write(byte[] bytes, int offset, int length) throws IOException {
      Objects.checkFromIndexSize(offset, length, bytes.length);
      ioLock.lock();
      try {
        ensureOpen();
        tls.write(ByteBuffer.wrap(bytes, offset, length), deadline(settings.writeTimeoutMillis()));
      } catch (IOException e) {
        abort();
        throw e;
      } finally {
        ioLock.unlock();
      }
    }
  };

  @Override
  public void close() {
    if (!closed.compareAndSet(false, true)) {
      return;
    }
    // The pool calls close under its lock. An alert is best effort, with no waiting on I/O.
    if (ioLock.tryLock()) {
      try {
        if (established) {
          tls.closeOutbound();
        }
      } catch (IOException ignored) {
        // The socket is discarded even if the peer cannot receive the alert.
      } finally {
        ioLock.unlock();
        closeResources();
      }
    } else {
      closeResources();
    }
  }

  @Override
  public void connect(Route route, ClientSettings settings) throws IOException {
    ioLock.lock();
    try {
      ensureOpen();
      this.settings = settings;
      ProxyHandler.connectTls(route, settings, this::openSocket);
      long deadline = deadline(settings.tlsHandshakeTimeoutMillis());
      channel.configureBlocking(false);
      selector = Selector.open();
      ensureOpen();
      key = channel.register(selector, 0);
      tls = new TLSStream(settings.sslEngineFactory().create(route.host(), route.port()), this);
      tls.handshake(deadline);
      established = true;
    } catch (ProxyHandler.TunnelRejected rejection) {
      // The exchange owns the final proxy response and releases the socket after reading its body.
      throw rejection;
    } catch (IOException | RuntimeException e) {
      abort();
      throw e;
    } finally {
      ioLock.unlock();
    }
  }

  @Override
  public InputStream input() {
    return input;
  }

  @Override
  public OutputStream output() {
    return output;
  }

  private Socket openSocket() throws IOException {
    ensureOpen();
    channel = SocketChannel.open();
    ensureOpen();
    return channel.socket();
  }

  static long deadline(int timeoutMillis) {
    return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
  }

  void checkDeadline(long deadline, String operation) throws IOException {
    ensureOpen();
    remaining(deadline, operation);
  }

  int readNetwork(ByteBuffer target, long deadline) throws IOException {
    if (established) {
      deadline = limitDeadline(deadline, settings.readTimeoutMillis());
    }
    while (true) {
      checkDeadline(deadline, "reading TLS records");
      int count = channel.read(target);
      if (count != 0) {
        return count;
      }
      awaitReady(SelectionKey.OP_READ, deadline, "reading TLS records");
    }
  }

  void runTasks(SSLEngine engine, long deadline) throws IOException {
    Runnable first = engine.getDelegatedTask();
    if (first == null) {
      throw new SSLException("TLS engine requested a missing delegated task");
    }
    FutureTask<Void> pending = new FutureTask<>(() -> {
      first.run();
      for (Runnable next; (next = engine.getDelegatedTask()) != null; ) {
        next.run();
      }
    }, null);
    tasks = pending;
    try {
      checkDeadline(deadline, "running TLS delegated tasks");
      Thread.startVirtualThread(pending);
      pending.get(remaining(deadline, "running TLS delegated tasks"), TimeUnit.NANOSECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("TLS delegated tasks interrupted");
    } catch (TimeoutException e) {
      throw new SocketTimeoutException("Timed out running TLS delegated tasks");
    } catch (CancellationException e) {
      throw new ClosedChannelException();
    } catch (ExecutionException e) {
      throw new SSLException("TLS delegated task failed", e.getCause());
    } finally {
      pending.cancel(true);
      tasks = null;
    }
  }

  void writeNetwork(ByteBuffer source, long deadline) throws IOException {
    if (established) {
      deadline = limitDeadline(deadline, settings.writeTimeoutMillis());
    }
    while (source.hasRemaining()) {
      checkDeadline(deadline, "writing TLS records");
      if (channel.write(source) == 0) {
        awaitReady(SelectionKey.OP_WRITE, deadline, "writing TLS records");
      }
    }
  }

  void writeAlert(ByteBuffer source) throws IOException {
    while (source.hasRemaining() && channel.write(source) > 0) {
      // Drain only what can be written immediately.
    }
  }

  private void abort() {
    closed.set(true);
    closeResources();
  }

  private void awaitReady(int operation, long deadline, String description) throws IOException {
    checkDeadline(deadline, description);
    try {
      key.interestOps(operation);
      long nanos = remaining(deadline, description);
      selector.select(1 + (nanos - 1) / 1_000_000);
      selector.selectedKeys().clear();
    } catch (CancelledKeyException | ClosedSelectorException e) {
      throw new ClosedChannelException();
    }
    checkDeadline(deadline, description);
  }

  private void closeResources() {
    FutureTask<Void> pending = tasks;
    if (pending != null) {
      pending.cancel(true);
    }
    closeQuietly(channel);
    closeQuietly(selector);
  }

  private static void closeQuietly(Closeable channel) {
    if (channel != null) {
      try {
        channel.close();
      } catch (IOException ignored) {
        // Nothing can reuse this connection after close.
      }
    }
  }

  private void ensureOpen() throws IOException {
    if (closed.get()) {
      throw new ClosedChannelException();
    }
    if (Thread.currentThread().isInterrupted()) {
      throw new InterruptedIOException("TLS operation interrupted");
    }
  }

  private static long limitDeadline(long deadline, int timeoutMillis) {
    long operationDeadline = deadline(timeoutMillis);
    return operationDeadline - deadline < 0 ? operationDeadline : deadline;
  }

  private static long remaining(long deadline, String operation) throws SocketTimeoutException {
    long remaining = deadline - System.nanoTime();
    if (remaining <= 0) {
      throw new SocketTimeoutException("Timed out " + operation);
    }
    return remaining;
  }
}
