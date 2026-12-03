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
package io.fusionauth.http.client.stage2;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.HTTPResponse;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotSame;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class Stage2ClientUnitTest {
  @Test
  public void completedWriteIsUnaffectedByAnAlreadyDequeuedDeadline() throws Exception {
    AtomicInteger closes = new AtomicInteger();
    AtomicReference<Runnable> dequeued = new AtomicReference<>();
    Class<?> connectionType = internal("Connection");
    var connectionConstructor = connectionType.getDeclaredConstructor(internal("Route"), internal("Transport"));
    connectionConstructor.setAccessible(true);
    var outputConstructor = internal("WriteTimeoutStream").getDeclaredConstructor(connectionType, ScheduledExecutorService.class, int.class);
    outputConstructor.setAccessible(true);

    try (ScheduledThreadPoolExecutor scheduler = new ScheduledThreadPoolExecutor(1) {
      @Override
      public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
        dequeued.set(command);
        return super.schedule(command, 1, TimeUnit.DAYS);
      }
    }; AutoCloseable connection = (AutoCloseable) connectionConstructor.newInstance(route("http://localhost/"), transport(closes, () -> {}))) {
      Object settings = invoke(new HTTPClientConfiguration(), "snapshot", new Class<?>[0]);
      invoke(connection, "connect", new Class<?>[]{settings.getClass()}, settings);
      OutputStream output = (OutputStream) outputConstructor.newInstance(connection, scheduler, 100);
      output.write(1);
      Runnable stale = dequeued.get();
      output.write(2);
      stale.run();
      assertEquals(closes.get(), 0);
    }
    assertEquals(closes.get(), 1);
  }

  @Test
  public void configurationRejectsInvalidLimitsAndTimeouts() {
    var configuration = new HTTPClientConfiguration();
    assertSame(configuration.withMaxConnections(1).withMaxConnectionsPerHost(1), configuration);
    assertSame(configuration.withPoolAcquireTimeout(Duration.ofMillis(1)).withWriteTimeout(Duration.ofMillis(1))
        .withIdleConnectionTimeout(Duration.ofMillis(1)), configuration);
    expectThrows(IllegalArgumentException.class, () -> configuration.withMaxConnections(0));
    expectThrows(IllegalArgumentException.class, () -> configuration.withMaxConnectionsPerHost(-1));
    expectThrows(IllegalArgumentException.class, () -> configuration.withPoolAcquireTimeout(Duration.ZERO));
    expectThrows(IllegalArgumentException.class, () -> configuration.withWriteTimeout(Duration.ofSeconds(-1)));
    expectThrows(IllegalArgumentException.class, () -> configuration.withIdleConnectionTimeout(Duration.ofDays(30)));
  }

  @Test
  public void leaseCountsUnconnectedSlotsAndReturnsExactlyOnce() throws Exception {
    AtomicLong clock = new AtomicLong();
    AtomicInteger closes = new AtomicInteger();
    var configuration = new HTTPClientConfiguration().withMaxConnections(2).withMaxConnectionsPerHost(1)
        .withPoolAcquireTimeout(Duration.ofMillis(30)).withIdleConnectionTimeout(Duration.ofNanos(1));
    Object settings = invoke(configuration, "snapshot", new Class<?>[0]);
    Class<?> poolType = internal("ConnectionPool");
    Class<?> routeType = internal("Route");
    Object route = route("http://LOCALHOST/");
    Object same = route("http://localhost:80/path");
    Object other = route("http://localhost:81/");
    Object third = route("http://localhost:82/");
    assertEquals(route, same);

    var constructor = poolType.getDeclaredConstructor(settings.getClass(), LongSupplier.class, Supplier.class);
    constructor.setAccessible(true);
    Supplier<Object> transport = () -> transport(closes, () -> {});
    try (AutoCloseable pool = (AutoCloseable) constructor.newInstance(settings, (LongSupplier) clock::get, transport)) {
      Object first = invoke(pool, "acquire", new Class<?>[]{routeType}, route);
      Object second = invoke(pool, "acquire", new Class<?>[]{routeType}, other);
      expectThrows(SocketTimeoutException.class, () -> invoke(pool, "acquire", new Class<?>[]{routeType}, same));
      expectThrows(SocketTimeoutException.class, () -> invoke(pool, "acquire", new Class<?>[]{routeType}, third));

      invoke(first, "finish", new Class<?>[]{boolean.class}, true);
      ((AutoCloseable) first).close();
      Object reused = invoke(pool, "acquire", new Class<?>[]{routeType}, same);
      assertSame(invoke(reused, "connection", new Class<?>[0]), invoke(first, "connection", new Class<?>[0]));
      assertEquals(closes.get(), 0);

      invoke(reused, "finish", new Class<?>[]{boolean.class}, true);
      clock.set(TimeUnit.MILLISECONDS.toNanos(1));
      invoke(pool, "expireIdle", new Class<?>[0]);
      assertEquals(closes.get(), 1);
      try (AutoCloseable fresh = (AutoCloseable) invoke(pool, "acquire", new Class<?>[]{routeType}, same)) {
        assertNotSame(invoke(fresh, "connection", new Class<?>[0]), invoke(reused, "connection", new Class<?>[0]));
      }
      ((AutoCloseable) second).close();
    }
    assertEquals(closes.get(), 3);
  }

  @Test
  public void workerIsVirtualForBothEntryPoints() throws Exception {
    AtomicInteger connects = new AtomicInteger();
    Supplier<Object> transport = () -> transport(new AtomicInteger(), () -> {
      assertTrue(Thread.currentThread().isVirtual(), "Expected the transport to run in a virtual thread");
      connects.incrementAndGet();
    });
    try (HTTPClient client = client(transport);
         HTTPResponse first = client.get("http://localhost/one");
         HTTPResponse second = client.getAsync("http://localhost/two").get(5, TimeUnit.SECONDS)) {
      assertEquals(first.bodyAsString(), "ok");
      assertEquals(second.bodyAsString(), "ok");
      assertEquals(connects.get(), 2);
    }
  }

  @Test
  public void openingFailureReleasesReservation() throws Exception {
    AtomicInteger attempts = new AtomicInteger();
    Supplier<Object> transport = () -> transport(new AtomicInteger(), () -> {
      if (attempts.getAndIncrement() == 0) {
        throw new IOException("Test connect failure");
      }
    });
    try (HTTPClient client = client(transport)) {
      assertEquals(expectThrows(IOException.class, () -> client.get("http://localhost/")).getMessage(), "Test connect failure");
      try (HTTPResponse next = client.getAsync("http://localhost/").get(5, TimeUnit.SECONDS)) {
        assertEquals(next.bodyAsString(), "ok");
      }
      assertEquals(attempts.get(), 2);
    }
  }

  private static HTTPClient client(Supplier<Object> transport) throws Exception {
    var constructor = HTTPClient.class.getDeclaredConstructor(HTTPClientConfiguration.class, Supplier.class);
    constructor.setAccessible(true);
    return constructor.newInstance(new HTTPClientConfiguration().withPoolAcquireTimeout(Duration.ofSeconds(1)), transport);
  }

  private static Class<?> internal(String name) throws ClassNotFoundException {
    return Class.forName("io.fusionauth.http.client.internal.stage2." + name);
  }

  private static Object invoke(Object target, String name, Class<?>[] types, Object... args) throws Exception {
    var method = target.getClass().getDeclaredMethod(name, types);
    method.setAccessible(true);
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      if (e.getCause() instanceof Exception exception) {
        throw exception;
      }
      throw (Error) e.getCause();
    }
  }

  private static Object route(String url) throws Exception {
    var method = internal("Route").getDeclaredMethod("of", URI.class);
    method.setAccessible(true);
    return method.invoke(null, URI.create(url));
  }

  private static Object transport(AtomicInteger closes, SocketAction connect) {
    try {
      Class<?> transport = internal("Transport");
      return Proxy.newProxyInstance(transport.getClassLoader(), new Class<?>[]{transport}, (proxy, method, args) -> {
        return switch (method.getName()) {
          case "connect" -> {
            connect.run();
            yield null;
          }
          case "input" -> new ByteArrayInputStream(("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
              .getBytes(StandardCharsets.US_ASCII));
          case "output" -> OutputStream.nullOutputStream();
          case "close" -> {
            closes.incrementAndGet();
            yield null;
          }
          default -> throw new AssertionError(method);
        };
      });
    } catch (ClassNotFoundException e) {
      throw new AssertionError(e);
    }
  }

  @FunctionalInterface
  private interface SocketAction {
    void run() throws IOException;
  }
}
