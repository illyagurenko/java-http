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
import java.io.InterruptedIOException;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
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
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

import io.fusionauth.http.client.HTTPResponse;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.client.internal.stage3.TLSConnection;
import io.fusionauth.http.client.internal.stage4.RedirectHandler;
import io.fusionauth.http.client.internal.stage4.RequestBody;
import io.fusionauth.http.client.internal.stage5.AuthExchange;
import io.fusionauth.http.client.internal.stage5.Origin;
import io.fusionauth.http.client.internal.stage5.ProxyHandler;
import io.fusionauth.http.client.internal.stage6.StaleConnectionRetry;

/** Runs request exchanges and owns the client transport resources. */
public final class ExchangeExecutor implements AutoCloseable {
  private final Set<Exchange> exchanges = new HashSet<>();
  private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
  private final ConnectionPool pool;
  private final ScheduledThreadPoolExecutor scheduler;
  private final ClientSettings settings;
  private final BiFunction<URI, ResponseParser.Result, HTTPResponse> responseFactory;
  private boolean closed;

  public ExchangeExecutor(ClientSettings settings, BiFunction<URI, ResponseParser.Result, HTTPResponse> responseFactory) {
    this(settings, route -> route.scheme().equals("https") ? new TLSConnection() : new PlainTransport(), responseFactory);
  }

  public ExchangeExecutor(ClientSettings settings, Supplier<Transport> transportFactory,
                          BiFunction<URI, ResponseParser.Result, HTTPResponse> responseFactory) {
    this(settings, route -> transportFactory.get(), responseFactory);
  }

  private ExchangeExecutor(ClientSettings settings, Function<Route, Transport> transportFactory,
                           BiFunction<URI, ResponseParser.Result, HTTPResponse> responseFactory) {
    this.settings = settings;
    this.responseFactory = responseFactory;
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

  public HTTPResponse execute(ClientRequest request) throws IOException {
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

  public CompletableFuture<HTTPResponse> executeAsync(ClientRequest request) {
    if (request.body() != null && !request.body().claim()) {
      return CompletableFuture.failedFuture(new IOException("Request body stream has already been used"));
    }
    Exchange exchange = new Exchange(request);
    synchronized (exchanges) {
      if (!closed) {
        exchanges.add(exchange);
        executor.execute(exchange.task);
        return exchange;
      }
    }
    exchange.closeSource();
    return CompletableFuture.failedFuture(new IOException("HTTP client is closed"));
  }

  private void remove(Exchange exchange) {
    synchronized (exchanges) {
      exchanges.remove(exchange);
    }
  }

  private final class Exchange extends CompletableFuture<HTTPResponse> {
    private final AtomicBoolean finished = new AtomicBoolean();
    private final RequestBody source;
    private final FutureTask<Void> task;
    private volatile ConnectionLease lease;
    private boolean staleRetried;

    private Exchange(ClientRequest request) {
      source = request.body();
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
      closeSource();
      return true;
    }

    private boolean publishCancellation(boolean mayInterruptIfRunning) {
      return super.cancel(mayInterruptIfRunning);
    }

    private void run(ClientRequest request) {
      try {
        RedirectHandler redirects = settings.followRedirects() ? new RedirectHandler(request, settings.maxRedirects()) : null;
        while (!finished.get()) {
          Hop hop = exchange(request, Route.of(request.uri(), settings.proxy()));
          if (hop == null) {
            return;
          }
          HTTPResponse response = hop.response();
          boolean delivered = false;
          try {
            ClientRequest next = redirects == null || hop.proxyResponse() ? null : redirects.next(request, response);
            if (next != null) {
              request = next;
              continue;
            }
            if (finished.compareAndSet(false, true)) {
              remove(this);
              delivered = super.complete(response);
            }
            return;
          } finally {
            if (!delivered) {
              response.close();
            }
          }
        }
      } catch (Throwable failure) {
        if (lease != null) {
          lease.close();
        }
        closeSource();
        if (finished.compareAndSet(false, true)) {
          remove(this);
          if (failure instanceof RejectedExecutionException) {
            failure = new IOException("HTTP client is closed", failure);
          }
          super.completeExceptionally(failure);
        }
      }
    }

    private Hop exchange(ClientRequest request, Route route) throws IOException, InterruptedException {
      boolean forward = ProxyHandler.forwardsHttp(route);
      String originTarget = RequestWriter.originTarget(request.uri());
      String target = forward ? ProxyHandler.absoluteTarget(request.uri(), originTarget) : originTarget;
      var configured = request.authenticator() == null ? settings.authenticators().get(Origin.of(request.uri())) :
          request.authenticator();
      var origin = new AuthExchange(AuthExchange.hasHeader(request, ProxyHandler.Authorization) ? null : configured,
                                    AuthExchange.context(request, target, false));
      var proxy = new AuthExchange(forward && !AuthExchange.hasHeader(request, ProxyHandler.ProxyAuthorization) ?
          route.proxy().authenticator() : null, AuthExchange.context(request, target, true));
      origin.start();
      proxy.start();
      boolean repeatable = request.body() == null || request.body().repeatable();
      while (!finished.get()) {
        lease = pool.acquire(route);
        if (finished.get()) {
          lease.close();
          return null;
        }

        ClientRequest outgoing = RedirectHandler.decorate(request, settings.cookieStore());
        if (proxy.header() != null || !forward && AuthExchange.hasHeader(outgoing, ProxyHandler.ProxyAuthorization)) {
          outgoing = AuthExchange.withHeader(outgoing, ProxyHandler.ProxyAuthorization, forward ? proxy.header() : null);
        }
        if (origin.header() != null) {
          outgoing = AuthExchange.withHeader(outgoing, ProxyHandler.Authorization, origin.header());
        }
        var parsed = send(outgoing, target, forward);
        if (parsed == null) {
          continue;
        }
        HTTPResponse response = responseFactory.apply(request.uri(), parsed);
        boolean keepResponse = false;
        try {
          if (forward && parsed.proxyResponse() &&
              proxy.retry(response.headers().getOrDefault(ProxyHandler.ProxyAuthenticate, List.of()), repeatable)) {
            continue;
          }
          if (!parsed.proxyResponse() && response.statusCode() == ProxyHandler.OriginChallenge &&
              origin.retry(response.headers().getOrDefault(ProxyHandler.WWWAuthenticate, List.of()), repeatable)) {
            continue;
          }
          keepResponse = true;
          return new Hop(response, parsed.proxyResponse());
        } finally {
          if (!keepResponse) {
            response.close();
          }
        }
      }
      return null;
    }

    private ResponseParser.Result send(ClientRequest request, String target, boolean forward) throws IOException {
      Connection connection = lease.connection();
      boolean monitor = connection.connected() && !staleRetried && StaleConnectionRetry.permitted(request);
      try {
        connection.connect(settings);
      } catch (ProxyHandler.TunnelRejected rejection) {
        closeSource();
        return rejection.response(lease::finish, settings.maxBufferedBodyBytes());
      }
      try {
        RequestWriter.write(request, target, new WriteTimeoutStream(connection, scheduler, settings.writeTimeoutMillis()));
      } finally {
        closeSource();
      }
      var head = readHead(connection, monitor);
      if (head == null) {
        return null;
      }
      return ResponseParser.readBody(request.method(), head, connection.input(), lease::finish,
                                     settings.maxBufferedBodyBytes(), forward && head.statusCode() == ProxyHandler.ProxyChallenge);
    }

    private ResponseParser.Head readHead(Connection connection, boolean monitor) throws IOException {
      if (!monitor) {
        return ResponseParser.readHead(connection.input());
      }
      var response = new StaleConnectionRetry(connection.input());
      try {
        return ResponseParser.readHead(response);
      } catch (IOException failure) {
        if (finished.get() || !response.isStale(failure)) {
          throw failure;
        }
        staleRetried = true;
        lease.close();
        return null;
      }
    }

    private void closeSource() {
      if (source != null) {
        source.close();
      }
    }
  }

  private record Hop(HTTPResponse response, boolean proxyResponse) {
  }
}
