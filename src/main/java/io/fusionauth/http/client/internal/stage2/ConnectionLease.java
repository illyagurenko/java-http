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

import java.util.concurrent.atomic.AtomicBoolean;

final class ConnectionLease implements AutoCloseable {
  private final Connection connection;
  private final AtomicBoolean finished = new AtomicBoolean();
  private final ConnectionPool pool;

  ConnectionLease(ConnectionPool pool, Connection connection) {
    this.pool = pool;
    this.connection = connection;
  }

  @Override
  public void close() {
    finish(false);
  }

  Connection connection() {
    return connection;
  }

  void finish(boolean reusable) {
    if (finished.compareAndSet(false, true)) {
      pool.release(connection, reusable);
    }
  }
}
