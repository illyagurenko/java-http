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
package io.fusionauth.http.client.stage6;

import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.HTTPClient;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static io.fusionauth.http.client.stage6.ClientFailureTest.read;
import static io.fusionauth.http.client.stage6.ClientFailureTest.single;
import static io.fusionauth.http.client.stage6.Stage6Fixture.accept;
import static io.fusionauth.http.client.stage6.Stage6Fixture.listen;
import static io.fusionauth.http.client.stage6.Stage6Fixture.ok;
import static io.fusionauth.http.client.stage6.Stage6Fixture.peer;
import static io.fusionauth.http.client.stage6.Stage6Fixture.raw;
import static io.fusionauth.http.client.stage6.Stage6Fixture.request;
import static io.fusionauth.http.client.stage6.Stage6Fixture.url;
import static io.fusionauth.http.client.stage6.Stage6Fixture.verify;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class ClientLifecycleTest {
  private static final HTTPMethod[] Methods = {HTTPMethod.GET, HTTPMethod.POST, HTTPMethod.PATCH};

  @DataProvider
  public Object[][] requestMethods() {
    return new Object[][]{{0}, {1}, {2}};
  }

  @Test(dataProvider = "requestMethods")
  public void staleIdleSocketRetriesGetAndNeverReplaysPostOrPatch(int index) throws Exception {
    HTTPMethod method = Methods[index];
    boolean retry = method.is(HTTPMethod.GET);
    var stale = new CountDownLatch(1);
    try (var listener = listen(); var client = new HTTPClient(single())) {
      var server = peer(() -> {
        try (Socket socket = accept(listener)) {
          assertEquals(request(socket), "GET /warm HTTP/1.1");
          ok(socket);
          socket.shutdownOutput();
          stale.countDown();
          assertEquals(request(socket), method.name() + " /work HTTP/1.1");
        }
        try (Socket socket = accept(listener)) {
          assertEquals(request(socket), retry ? "GET /work HTTP/1.1" : "GET /recover HTTP/1.1");
          ok(socket);
        }
        return null;
      });
      assertEquals(read(client, url(listener) + "warm"), "ok");
      assertTrue(stale.await(5, TimeUnit.SECONDS));
      if (retry) {
        assertEquals(read(client, url(listener) + "work"), "ok");
      } else {
        assertThrows(EOFException.class, () -> client.request(method, url(listener) + "work").body("work").execute());
        assertEquals(read(client, url(listener) + "recover"), "ok");
      }
      verify(server);
    }
  }

  @Test
  public void noReplayAfterPartialResponseOnReusedConnection() throws Exception {
    try (var listener = listen(); var client = new HTTPClient(single())) {
      var server = peer(() -> {
        try (var socket = accept(listener)) {
          request(socket);
          ok(socket);
          assertEquals(request(socket), "GET /partial HTTP/1.1");
          raw(socket, "HTTP/1.1 200 OK\r\nX-Part");
          socket.shutdownOutput();
        }
        try (var socket = accept(listener)) {
          assertEquals(request(socket), "GET /recover HTTP/1.1");
          ok(socket);
        }
        return null;
      });
      assertEquals(read(client, url(listener)), "ok");
      assertThrows(EOFException.class, () -> client.get(url(listener) + "partial"));
      assertEquals(read(client, url(listener) + "recover"), "ok");
      verify(server);
    }
  }

  @Test
  public void poolTimeoutAndRepeatedCloseLeaveNextLeaseUsable() throws Exception {
    try (var listener = listen();
         var client = new HTTPClient(single().withPoolAcquireTimeout(Duration.ofMillis(225)))) {
      var server = peer(() -> {
        try (var held = accept(listener)) {
          request(held);
          raw(held, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n");
          assertEquals(held.getInputStream().read(), -1);
        }
        try (var socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      try (var response = client.get(url(listener))) {
        var failure = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor();
        try (failure) {
          var waiter = failure.submit(() -> assertThrows(SocketTimeoutException.class, () -> client.get(url(listener))));
          waiter.get(5, TimeUnit.SECONDS);
        }
        response.close();
        response.close();
      }
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }

  @Test
  public void tryWithResourcesClosesIdleSocketAndUnblocksActiveBody() throws Exception {
    CountDownLatch bodyRead = new CountDownLatch(1);
    try (var idle = listen(); var active = listen()) {
      var idleServer = peer(() -> {
        try (var socket = accept(idle)) {
          request(socket);
          ok(socket);
          assertEquals(socket.getInputStream().read(), -1);
        }
        return null;
      });
      var activeServer = peer(() -> {
        try (var socket = accept(active)) {
          request(socket);
          raw(socket, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n");
          assertEquals(socket.getInputStream().read(), -1);
        }
        return null;
      });
      java.util.concurrent.FutureTask<Void> reader;
      var client = new HTTPClient(single().withMaxConnections(2));
      try (client) {
        assertEquals(read(client, url(idle)), "ok");
        var response = client.get(url(active));
        reader = peer(() -> {
          try (response; var body = response.bodyAsStream()) {
            bodyRead.countDown();
            assertThrows(IOException.class, body::read);
          }
          return null;
        });
        assertTrue(bodyRead.await(5, TimeUnit.SECONDS));
      }
      verify(reader);
      verify(idleServer);
      verify(activeServer);
      client.close();
      assertThrows(IOException.class, () -> client.get(url(idle)));
    }
  }

  @Test
  public void cancellingPreHeaderFutureClosesSocketAndFreesSlot() throws Exception {
    CountDownLatch requestSeen = new CountDownLatch(1);
    try (var listener = listen(); var client = new HTTPClient(single())) {
      var server = peer(() -> {
        try (var socket = accept(listener)) {
          request(socket);
          requestSeen.countDown();
          assertEquals(socket.getInputStream().read(), -1);
        }
        try (var socket = accept(listener)) {
          request(socket);
          ok(socket);
        }
        return null;
      });
      var response = client.getAsync(url(listener));
      assertTrue(requestSeen.await(5, TimeUnit.SECONDS));
      assertTrue(response.cancel(true));
      assertTrue(response.isCancelled());
      assertEquals(read(client, url(listener)), "ok");
      verify(server);
    }
  }
}
