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
package io.fusionauth.http.client;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import io.fusionauth.http.HTTPMethod;

/**
 * Thread-safe HTTP/1.1 client. Requests use virtual threads and a shared pool of TCP connections.
 * Read or close each response before releasing it. Closing the client cancels outstanding requests
 * and closes idle and active connections.
 *
 * <pre>{@code
 * try (HTTPClient client = new HTTPClient();
 *      HTTPResponse response = client.get("http://localhost:8080/users")) {
 *   System.out.println(response.bodyAsString());
 * }
 * }</pre>
 */
public final class HTTPClient implements AutoCloseable {
  private final Set<Exchange> exchanges = new HashSet<>();
  private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
  private final ConnectionPool pool;
  private final ScheduledThreadPoolExecutor scheduler;
  private final HTTPClientConfiguration.Settings settings;
  private boolean closed;

  /** Creates a client with the default configuration. */
  public HTTPClient() {
    this(new HTTPClientConfiguration());
  }

  /**
   * Creates a client with a snapshot of the configuration.
   *
   * @param configuration settings to copy
   * @throws NullPointerException if configuration is null
   */
  public HTTPClient(HTTPClientConfiguration configuration) {
    this(configuration, PlainTransport::new);
  }

  HTTPClient(HTTPClientConfiguration configuration, Supplier<Transport> transportFactory) {
    settings = configuration.snapshot();
    pool = new ConnectionPool(settings, System::nanoTime, transportFactory);
    scheduler = new ScheduledThreadPoolExecutor(1, Thread.ofPlatform().daemon().name("java-http-client-timer").factory());
    scheduler.setRemoveOnCancelPolicy(true);
    int sweepMillis = Math.min(1_000, settings.idleConnectionTimeoutMillis());
    scheduler.scheduleWithFixedDelay(pool::expireIdle, sweepMillis, sweepMillis, TimeUnit.MILLISECONDS);
  }

  /** Closes active requests and responses. Subsequent execution fails with an I/O error. */
  @Override
  public void close() {
    Set<Exchange> active;
    synchronized (exchanges) {
      if (closed) {
        return;
      }
      closed = true;
      active = Set.copyOf(exchanges);
    }
    var cancelled = active.stream().filter(Exchange::abort).toList();
    pool.close();
    executor.shutdownNow();
    scheduler.shutdownNow();
    cancelled.forEach(exchange -> exchange.publishCancellation(true));
  }

  /**
   * Prepares a DELETE request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder delete(String url) {
    return request(HTTPMethod.DELETE, url);
  }

  /**
   * Executes a GET request. The caller must read the body or close the response.
   * @param url an absolute HTTP URL
   * @return the response with its final status and headers
   * @throws IllegalArgumentException if the URL is invalid
   * @throws IOException if execution fails or the client is closed
   */
  public HTTPResponse get(String url) throws IOException {
    return request(HTTPMethod.GET, url).execute();
  }

  /**
   * Schedules a GET request on a virtual thread. Read or close the delivered response.
   * Cancelling the returned future before completion abandons the request and its connection.
   *
   * @param url an absolute HTTP URL
   * @return a future completed after final headers are received or completed exceptionally if execution fails
   * @throws IllegalArgumentException if the URL is invalid
   */
  public CompletableFuture<HTTPResponse> getAsync(String url) {
    return request(HTTPMethod.GET, url).executeAsync();
  }

  /**
   * Prepares a HEAD request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder head(String url) {
    return request(HTTPMethod.HEAD, url);
  }

  /**
   * Prepares an OPTIONS request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder options(String url) {
    return request(HTTPMethod.OPTIONS, url);
  }

  /**
   * Prepares a PATCH request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder patch(String url) {
    return request(HTTPMethod.PATCH, url);
  }

  /**
   * Prepares a POST request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder post(String url) {
    return request(HTTPMethod.POST, url);
  }

  /**
   * Prepares a PUT request.
   * @param url an absolute HTTP URL
   * @return the request builder
   * @throws IllegalArgumentException if the URL is invalid
   */
  public HTTPRequestBuilder put(String url) {
    return request(HTTPMethod.PUT, url);
  }

  /**
   * Prepares a request for an origin resource. A URL fragment is ignored on the wire.
   *
   * @param method GET, HEAD, POST, PUT, DELETE, PATCH or OPTIONS
   * @param url an absolute HTTP URL without user information
   * @return the request builder
   * @throws IllegalArgumentException if the method or URL is unsupported
   * @throws NullPointerException if an argument is null
   */
  public HTTPRequestBuilder request(HTTPMethod method, String url) {
    return new HTTPRequestBuilder(this, method, URI.create(url));
  }

  HTTPResponse execute(ClientRequest request) throws IOException {
    CompletableFuture<HTTPResponse> response = executeAsync(request);
    try {
      return response.get();
    } catch (InterruptedException e) {
      if (!response.cancel(true)) {
        // Final headers can win the completion race while the caller is being interrupted.
        response.thenAccept(HTTPResponse::close);
      }
      Thread.currentThread().interrupt();
      InterruptedIOException interrupted = new InterruptedIOException("Interrupted waiting for the HTTP response");
      interrupted.initCause(e);
      throw interrupted;
    } catch (CancellationException e) {
      throw new IOException("HTTP request was cancelled", e);
    } catch (ExecutionException e) {
      if (e.getCause() instanceof IOException ioException) {
        throw ioException;
      }
      if (e.getCause() instanceof RuntimeException runtimeException) {
        throw runtimeException;
      }
      if (e.getCause() instanceof Error error) {
        throw error;
      }
      throw new IOException("HTTP request failed", e.getCause());
    }
  }

  CompletableFuture<HTTPResponse> executeAsync(ClientRequest request) {
    Exchange exchange = new Exchange(request);
    synchronized (exchanges) {
      if (closed) {
        return CompletableFuture.failedFuture(new IOException("HTTP client is closed"));
      }
      exchanges.add(exchange);
      executor.execute(exchange.task);
    }
    return exchange;
  }

  private void remove(Exchange exchange) {
    synchronized (exchanges) {
      exchanges.remove(exchange);
    }
  }

  private final class Exchange extends CompletableFuture<HTTPResponse> {
    private final AtomicBoolean finished = new AtomicBoolean();
    private final FutureTask<Void> task;
    private volatile ConnectionLease lease;

    private Exchange(ClientRequest request) {
      task = new FutureTask<>(() -> run(request), null);
    }

    @Override
    public boolean cancel(boolean mayInterruptIfRunning) {
      return abort() ? publishCancellation(mayInterruptIfRunning) : isCancelled();
    }

    private boolean abort() {
      if (isDone() || !finished.compareAndSet(false, true)) {
        return false;
      }
      task.cancel(true);
      ConnectionLease active = lease;
      if (active != null) {
        active.close();
      }
      remove(this);
      return true;
    }

    private boolean publishCancellation(boolean mayInterruptIfRunning) {
      return super.cancel(mayInterruptIfRunning);
    }

    private void run(ClientRequest request) {
      try {
        lease = pool.acquire(Route.of(request.uri()));
        if (finished.get()) {
          lease.close();
          return;
        }

        Connection connection = lease.connection();
        connection.connect(settings);
        RequestWriter.write(request, new WriteTimeoutStream(connection, scheduler, settings.writeTimeoutMillis()));
        HTTPResponse response = ResponseParser.read(request, connection.input(), lease, settings.maxBufferedBodyBytes());
        if (finished.compareAndSet(false, true)) {
          remove(this);
          if (super.complete(response)) {
            return;
          }
        }
        response.close();
      } catch (Throwable failure) {
        if (lease != null) {
          lease.close();
        }
        if (finished.compareAndSet(false, true)) {
          remove(this);
          if (failure instanceof RejectedExecutionException) {
            failure = new IOException("HTTP client is closed", failure);
          }
          super.completeExceptionally(failure);
        }
      }
    }
  }
}
