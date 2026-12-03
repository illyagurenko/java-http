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

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.HTTPResponse;
import io.fusionauth.http.log.SystemOutLoggerFactory;
import io.fusionauth.http.server.HTTPListenerConfiguration;
import io.fusionauth.http.server.HTTPServer;
import io.fusionauth.http.server.HTTPServerConfiguration;
import io.fusionauth.http.server.ThreadSafeCountingInstrumenter;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class Stage2ClientIntegrationTest {
  private static final String Ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  private static final String EmptyAndClose = "HTTP/1.1 204 No Content\r\nConnection: keep-alive, CLOSE\r\n\r\n";

  @Test
  public void reusesOneConnectionAcrossResponseFramingModes() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection())) {
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          var input = new BufferedInputStream(socket.getInputStream());
          readRequest(input);
          send(socket, Ok);
          readRequest(input);
          send(socket, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-End: yes\r\n\r\n");
          readRequest(input);
          send(socket, "HTTP/1.1 204 No Content\r\n\r\n");
          readRequest(input);
          send(socket, EmptyAndClose);
          assertEquals(input.read(), -1);
        }
        try (Socket next = accept(server)) {
          readRequest(next.getInputStream());
          send(next, Ok);
        }
      });

      try (HTTPResponse first = client.get(url(server))) {
        assertEquals(first.bodyAsString(), "ok");
        try (HTTPResponse second = client.getAsync(url(server)).get(5, TimeUnit.SECONDS)) {
          first.close();
          assertEquals(second.bodyAsString(), "ok");
        }
      }
      try (HTTPResponse empty = client.get(url(server));
           HTTPResponse next = client.get(url(server))) {
        assertEquals(empty.statusCode(), 204);
        assertEquals(next.statusCode(), 204);
      }
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void waitsForSlotAndDiscardsAnAbandonedBody() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection().withPoolAcquireTimeout(Duration.ofMillis(200)))) {
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          send(socket, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
          expectPeerClosed(socket);
        }
        replyOnce(server);
      });
      try (HTTPResponse held = client.get(url(server))) {
        ExecutionException failure = expectThrows(ExecutionException.class, () -> client.getAsync(url(server)).get(5, TimeUnit.SECONDS));
        assertTrue(failure.getCause() instanceof SocketTimeoutException);
        assertTrue(failure.getCause().getMessage().contains("pool"));
      }
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void cancelledWaiterCannotConsumeTheNextLease() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection())) {
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          var input = new BufferedInputStream(socket.getInputStream());
          readRequest(input);
          send(socket, Ok);
          readRequest(input);
          send(socket, Ok);
        }
      });
      try (HTTPResponse held = client.get(url(server))) {
        var cancelled = client.getAsync(url(server) + "/cancelled");
        var next = client.getAsync(url(server) + "/next");
        assertTrue(cancelled.cancel(true));
        assertFalse(next.isDone());
        assertEquals(held.bodyAsString(), "ok");
        assertEquals(read(next.get(5, TimeUnit.SECONDS)), "ok");
        assertTrue(cancelled.isCancelled());
      }
      verify(peer);
    }
  }

  @Test
  public void cancellationWhileReadingHeadersClosesSocket() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection())) {
      CountDownLatch seen = new CountDownLatch(1);
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          seen.countDown();
          expectPeerClosed(socket);
        }
        replyOnce(server);
      });
      var request = client.getAsync(url(server));
      await(seen);
      assertTrue(request.cancel(false));
      assertTrue(request.isCancelled());
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void synchronousInterruptionCancelsExchangeAndRestoresFlag() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection())) {
      CountDownLatch seen = new CountDownLatch(1);
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          seen.countDown();
          expectPeerClosed(socket);
        }
        replyOnce(server);
      });
      FutureTask<Boolean> waiting = new FutureTask<>(() -> {
        expectThrows(InterruptedIOException.class, () -> client.get(url(server)));
        return Thread.currentThread().isInterrupted();
      });
      Thread caller = Thread.ofPlatform().daemon().start(waiting);
      await(seen);
      caller.interrupt();
      assertTrue(waiting.get(5, TimeUnit.SECONDS));
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void expiresIdleSocketWithoutAnotherRequest() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection().withIdleConnectionTimeout(Duration.ofMillis(50)))) {
      CountDownLatch expired = new CountDownLatch(1);
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          send(socket, Ok);
          expectPeerClosed(socket);
          expired.countDown();
        }
        replyOnce(server);
      });
      assertEquals(read(client.get(url(server))), "ok");
      await(expired);
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void globalLimitEvictsIdleConnectionForAnotherOrigin() throws Exception {
    try (ServerSocket firstServer = listen(); ServerSocket secondServer = listen(); HTTPClient client = new HTTPClient(singleConnection())) {
      CountDownLatch evicted = new CountDownLatch(1);
      FutureTask<Void> firstPeer = start(() -> {
        try (Socket socket = accept(firstServer)) {
          readRequest(socket.getInputStream());
          send(socket, Ok);
          expectPeerClosed(socket);
          evicted.countDown();
        }
      });
      FutureTask<Void> secondPeer = start(() -> {
        await(evicted);
        replyOnce(secondServer);
      });
      assertEquals(read(client.get(url(firstServer))), "ok");
      assertEquals(read(client.get(url(secondServer))), "ok");
      verify(firstPeer);
      verify(secondPeer);
    }
  }

  @Test
  public void repositoryServerCountsOneTcpConnectionAcrossRequests() throws Exception {
    InetSocketAddress address;
    try (ServerSocket reserved = listen()) {
      address = (InetSocketAddress) reserved.getLocalSocketAddress();
    }
    var instrumenter = new ThreadSafeCountingInstrumenter();
    var configuration = new HTTPServerConfiguration()
        .withListener(new HTTPListenerConfiguration(address.getAddress(), address.getPort()))
        .withLoggerFactory(new SystemOutLoggerFactory())
        .withInstrumenter(instrumenter)
        .withHandler((request, response) -> response.getOutputStream().write(new byte[]{'o', 'k'}));
    try (HTTPServer server = new HTTPServer().withConfiguration(configuration).start();
         HTTPClient client = new HTTPClient(singleConnection())) {
      String endpoint = "http://127.0.0.1:" + address.getPort();
      assertEquals(read(client.get(endpoint)), "ok");
      assertEquals(read(client.getAsync(endpoint).get(5, TimeUnit.SECONDS)), "ok");
      assertEquals(read(client.get(endpoint)), "ok");
      assertEquals(instrumenter.getAcceptedRequests(), 3L);
      assertEquals(instrumenter.getAcceptedConnections(), 1L);
    }
  }

  @Test
  public void closesIdleAndActiveSocketsAndRejectsNewRequests() throws Exception {
    try (ServerSocket idleServer = listen();
         ServerSocket activeServer = listen();
         HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withMaxConnections(2))) {
      CountDownLatch activeSeen = new CountDownLatch(1);
      FutureTask<Void> idlePeer = start(() -> {
        try (Socket socket = accept(idleServer)) {
          readRequest(socket.getInputStream());
          send(socket, Ok);
          expectPeerClosed(socket);
        }
      });
      FutureTask<Void> activePeer = start(() -> {
        try (Socket socket = accept(activeServer)) {
          readRequest(socket.getInputStream());
          activeSeen.countDown();
          expectPeerClosed(socket);
        }
      });
      assertEquals(read(client.get(url(idleServer))), "ok");
      var active = client.getAsync(url(activeServer));
      await(activeSeen);
      client.close();
      client.close();
      assertTrue(active.isCancelled());
      expectThrows(IOException.class, () -> client.get(url(idleServer)));
      verify(idlePeer);
      verify(activePeer);
    }
  }

  @Test
  public void timedOutReadAndTruncatedBodyEachFreeTheSlot() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(singleConnection().withReadTimeout(Duration.ofMillis(250)))) {
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          send(socket, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
          expectPeerClosed(socket);
        }
        try (Socket socket = accept(server)) {
          readRequest(socket.getInputStream());
          send(socket, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no");
        }
        replyOnce(server);
      });
      try (HTTPResponse response = client.get(url(server))) {
        expectThrows(SocketTimeoutException.class, response::bodyAsString);
      }
      try (HTTPResponse response = client.get(url(server))) {
        expectThrows(EOFException.class, response::bodyAsString);
      }
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void writeTimeoutClosesStalledConnectionAndReleasesSlot() throws Exception {
    try (ServerSocket server = new ServerSocket();
         HTTPClient client = new HTTPClient(singleConnection().withWriteTimeout(Duration.ofMillis(900)))) {
      server.setReceiveBufferSize(1024);
      server.bind(new InetSocketAddress("127.0.0.1", 0));
      server.setSoTimeout(5000);
      CountDownLatch stalled = new CountDownLatch(1);
      CountDownLatch checked = new CountDownLatch(1);
      FutureTask<Void> peer = start(() -> {
        try (Socket socket = accept(server)) {
          assertTrue(socket.isConnected());
          stalled.countDown();
          await(checked);
        }
        replyOnce(server);
      });
      var pending = client.post(url(server)).body(new byte[16 * 1024 * 1024]).executeAsync();
      await(stalled);
      try {
        var failure = expectThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
        assertTrue(failure.getCause() instanceof SocketTimeoutException);
        assertTrue(failure.getCause().getMessage().contains("writing"));
      } finally {
        checked.countDown();
      }
      assertEquals(read(client.get(url(server))), "ok");
      verify(peer);
    }
  }

  @Test
  public void concurrentSmokeTestUsesTwoConnectionsForThirtyRequests() throws Exception {
    try (ServerSocket server = listen();
         HTTPClient client = new HTTPClient(new HTTPClientConfiguration().withMaxConnections(3).withMaxConnectionsPerHost(2))) {
      int total = 30;
      var requests = new AtomicInteger();
      var handlersReady = new CountDownLatch(2);
      List<FutureTask<Void>> handlers = new ArrayList<>();
      FutureTask<Void> peer = start(() -> {
        for (int i = 0; i < 2; i++) {
          Socket socket = accept(server);
          handlers.add(start(() -> {
            try (socket) {
              var input = new BufferedInputStream(socket.getInputStream());
              handlersReady.countDown();
              await(handlersReady);
              while (readRequest(input)) {
                requests.incrementAndGet();
                send(socket, Ok);
              }
            }
          }));
        }
      });

      List<CompletableFuture<Void>> results = new ArrayList<>();
      for (int i = 0; i < total; i++) {
        results.add(client.getAsync(url(server)).thenAccept(response -> {
          try {
            assertEquals(read(response), "ok");
          } catch (IOException e) {
            throw new AssertionError(e);
          }
        }));
      }
      CompletableFuture.allOf(results.toArray(CompletableFuture[]::new)).get(8, TimeUnit.SECONDS);
      client.close();
      verify(peer);
      for (var handler : handlers) {
        verify(handler);
      }
      assertEquals(requests.get(), total);
    }
  }

  private static Socket accept(ServerSocket server) throws IOException {
    Socket socket = server.accept();
    socket.setSoTimeout(5000);
    return socket;
  }

  private static void await(CountDownLatch latch) throws InterruptedException {
    assertTrue(latch.await(5, TimeUnit.SECONDS));
  }

  private static void expectPeerClosed(Socket socket) throws IOException {
    assertEquals(socket.getInputStream().read(), -1);
  }

  private static ServerSocket listen() throws IOException {
    ServerSocket server = new ServerSocket();
    server.bind(new InetSocketAddress("127.0.0.1", 0));
    server.setSoTimeout(5000);
    return server;
  }

  private static String read(HTTPResponse response) throws IOException {
    try (response) {
      return response.bodyAsString();
    }
  }

  private static boolean readRequest(InputStream input) throws IOException {
    int tail = 0;
    for (int count = 0; count < 8192; count++) {
      int next = input.read();
      if (next == -1) {
        if (count == 0) {
          return false;
        }
        break;
      }
      tail = (tail << 8) | next;
      if (tail == 0x0d0a0d0a) {
        return true;
      }
    }
    throw new EOFException("Incomplete test request headers");
  }

  private static void replyOnce(ServerSocket listener) throws IOException {
    try (Socket socket = accept(listener)) {
      assertTrue(readRequest(socket.getInputStream()));
      send(socket, Ok);
    }
  }

  private static void send(Socket socket, String wire) throws IOException {
    socket.getOutputStream().write(wire.getBytes(StandardCharsets.US_ASCII));
  }

  private static HTTPClientConfiguration singleConnection() {
    return new HTTPClientConfiguration().withMaxConnections(1).withMaxConnectionsPerHost(1)
        .withPoolAcquireTimeout(Duration.ofSeconds(4)).withReadTimeout(Duration.ofSeconds(4));
  }

  private static FutureTask<Void> start(Peer peer) {
    FutureTask<Void> task = new FutureTask<>(() -> {
      peer.run();
      return null;
    });
    Thread.ofPlatform().daemon().start(task);
    return task;
  }

  private static String url(ServerSocket server) {
    return "http://127.0.0.1:" + server.getLocalPort();
  }

  private static void verify(FutureTask<Void> peer) throws Exception {
    assertNotNull(peer);
    try {
      peer.get(6, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      throw new AssertionError("Loopback peer failed", e.getCause());
    }
  }

  @FunctionalInterface
  private interface Peer {
    void run() throws Exception;
  }
}
