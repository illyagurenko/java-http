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
import java.net.SocketTimeoutException;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

final class ConnectionPool implements AutoCloseable {
  private final Map<Connection, Slot> slots = new LinkedHashMap<>();
  private final ReentrantLock lock = new ReentrantLock();
  private final Condition changed = lock.newCondition();
  private final LongSupplier nanoTime;
  private final ClientSettings settings;
  private final Function<Route, Transport> transportFactory;
  private boolean closed;

  ConnectionPool(ClientSettings settings, LongSupplier nanoTime, Supplier<Transport> transportFactory) {
    this(settings, nanoTime, route -> transportFactory.get());
  }

  ConnectionPool(ClientSettings settings, LongSupplier nanoTime, Function<Route, Transport> transportFactory) {
    this.settings = settings;
    this.nanoTime = nanoTime;
    this.transportFactory = transportFactory;
  }

  @Override
  public void close() {
    lock.lock();
    try {
      closed = true;
      // Plain sockets do not use SO_LINGER. Actual HTTP I/O takes place outside this lock.
      slots.keySet().forEach(Connection::close);
      slots.clear();
      changed.signalAll();
    } finally {
      lock.unlock();
    }
  }

  ConnectionLease acquire(Route route) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(settings.poolAcquireTimeoutMillis());
    lock.lockInterruptibly();
    try {
      while (!closed) {
        removeExpired();
        Connection idleForOtherRoute = null;
        int connectionsForRoute = 0;
        for (var entry : slots.entrySet()) {
          Connection connection = entry.getKey();
          Slot slot = entry.getValue();
          if (connection.route().equals(route)) {
            if (slot.idle) {
              slot.idle = false;
              return new ConnectionLease(this, connection);
            }
            connectionsForRoute++;
          } else if (slot.idle && idleForOtherRoute == null) {
            idleForOtherRoute = connection;
          }
        }

        if (connectionsForRoute < settings.maxConnectionsPerHost() &&
            (slots.size() < settings.maxConnections() || idleForOtherRoute != null)) {
          if (slots.size() >= settings.maxConnections()) {
            idleForOtherRoute.close();
            slots.remove(idleForOtherRoute);
          }
          Connection connection = new Connection(route, transportFactory.apply(route));
          slots.put(connection, new Slot());
          return new ConnectionLease(this, connection);
        }

        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
          throw new SocketTimeoutException("Timed out waiting for an HTTP connection from the pool");
        }
        changed.awaitNanos(remaining);
      }
      throw new IOException("HTTP client is closed");
    } finally {
      lock.unlock();
    }
  }

  void expireIdle() {
    lock.lock();
    try {
      if (removeExpired()) {
        changed.signalAll();
      }
    } finally {
      lock.unlock();
    }
  }

  void release(Connection connection, boolean reusable) {
    lock.lock();
    try {
      Slot slot = slots.get(connection);
      if (slot != null) {
        if (reusable) {
          slot.idleSince = nanoTime.getAsLong();
          slot.idle = true;
        } else {
          connection.close();
          slots.remove(connection);
        }
        changed.signalAll();
      }
    } finally {
      lock.unlock();
    }
  }

  private boolean removeExpired() {
    long now = nanoTime.getAsLong();
    long idleLimit = TimeUnit.MILLISECONDS.toNanos(settings.idleConnectionTimeoutMillis());
    boolean removed = false;
    Iterator<Map.Entry<Connection, Slot>> iterator = slots.entrySet().iterator();
    while (iterator.hasNext()) {
      var entry = iterator.next();
      Slot slot = entry.getValue();
      if (slot.idle && now - slot.idleSince >= idleLimit) {
        entry.getKey().close();
        iterator.remove();
        removed = true;
      }
    }
    return removed;
  }

  private static final class Slot {
    private boolean idle;
    private long idleSince;
  }
}
