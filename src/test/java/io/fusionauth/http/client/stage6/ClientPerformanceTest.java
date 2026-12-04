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

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.server.ThreadSafeCountingInstrumenter;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;

public class ClientPerformanceTest {
  private static final int Concurrency = 32;
  private static final int Connections = 8;
  private static final int Warmup = 24;
  private static final int SmallRequests = 1024;
  private static final int FileRequests = 64;
  private static final long MiB = 1024L * 1024;

  @DataProvider
  public Object[][] protocols() {
    return new Object[][]{{0}, {1}};
  }

  @Test(dataProvider = "protocols")
  public void comparesColdAndKeepAliveAcrossVirtualThreads(int index) throws Exception {
    boolean tls = index == 1;
    Path file = Files.createTempFile("java-http-stage6-load-", ".bin");
    try {
      fill(file, MiB);
      for (String application : new String[]{"small", "file"}) {
        boolean upload = application.equals("file");
        long length = upload ? Files.size(file) : 0;
        int count = upload ? FileRequests : SmallRequests;
        var cold = run(tls, false, upload ? file : null, length, count, application);
        var warm = run(tls, true, upload ? file : null, length, count, application);
        assertEquals(cold.tcpConnections(), (long) Warmup + count);
        assertTrue(warm.tcpConnections() <= Connections, "Expected real TCP reuse: " + warm);
        assertTrue(warm.tcpConnections() < cold.tcpConnections());
        assertTrue(warm.peakActive() > 1, "Expected concurrent requests: " + warm);
      }
    } finally {
      Files.deleteIfExists(file);
    }
  }

  @Test
  public void largeFilesStreamWithABoundedHeap() throws Exception {
    var counter = new ThreadSafeCountingInstrumenter();
    try (var listener = Stage6Fixture.origin(false, (request, response) -> {
      Path incoming = Files.createTempFile("java-http-stage6-server-", ".bin");
      try {
        try (var output = Files.newOutputStream(incoming)) {
          request.getInputStream().transferTo(output);
        }
        response.setHeader(Headers.ContentType, "application/octet-stream");
        if (!request.isChunked()) {
          response.setContentLength(Files.size(incoming));
        }
        try (var output = response.getOutputStream(); var input = Files.newInputStream(incoming)) {
          input.transferTo(output);
        }
      } finally {
        Files.deleteIfExists(incoming);
      }
    }, settings -> settings.withInstrumenter(counter).withMaxRequestBodySize(Map.of("*", 64 * 1024 * 1024)));
         var client = new HTTPClient(config(listener, 1))) {
      for (long size : new long[]{8 * MiB, 48 * MiB}) {
        Path source = Files.createTempFile("java-http-stage6-stream-", ".bin");
        Path destination = Files.createTempFile("java-http-stage6-save-", ".bin");
        try {
          fill(source, size);
          long usedBefore = usedHeap();
          byte[] expected = digest(source);
          var builder = client.post(listener.url()).header(Headers.AcceptEncoding, "identity")
              .header(Headers.ContentType, "application/octet-stream");
          if (size == 8 * MiB) {
            builder.body(source);
          } else {
            builder.body(Files.newInputStream(source), -1);
          }
          try (var response = builder.execute()) {
            assertEquals(response.statusCode(), 200);
            assertEquals(response.saveBody(destination), size);
          }
          assertEquals(digest(destination), expected);
          System.out.printf(Locale.ROOT, "client-streaming bytes=%d heapLimit=%d heapUsedBefore=%d heapUsedAfter=%d%n",
              size, Runtime.getRuntime().maxMemory(), usedBefore, usedHeap());
        } finally {
          Files.deleteIfExists(source);
          Files.deleteIfExists(destination);
        }
      }
      assertEquals(counter.getAcceptedConnections(), 1L);
      client.close();
      awaitNoWorkers(counter);
    }
  }

  private static Sample run(boolean tls, boolean keepAlive, Path file, long length, int count, String application) throws Exception {
    var counter = new ThreadSafeCountingInstrumenter();
    var active = new AtomicInteger();
    var peak = new AtomicInteger();
    byte[] expected = file == null ? null : digest(file);
    Sample result;
    try (var listener = Stage6Fixture.origin(tls, (request, response) -> {
      peak.accumulateAndGet(active.incrementAndGet(), Math::max);
      try {
        if (!keepAlive) {
          response.setHeader(Headers.Connection, "close");
        }
        if (file == null) {
          response.setContentLength(2);
          try (var output = response.getOutputStream()) {
            output.write(new byte[]{'o', 'k'});
          }
        } else {
          assertEquals(digest(request.getInputStream()), expected);
          response.setHeader(Headers.ContentType, "application/octet-stream");
          response.setContentLength(length);
          try (var output = response.getOutputStream(); var input = Files.newInputStream(file)) {
            input.transferTo(output);
          }
        }
      } finally {
        active.decrementAndGet();
      }
    }, settings -> settings.withInstrumenter(counter).withMaxRequestBodySize(Map.of("*", 8 * 1024 * 1024)));
         var client = new HTTPClient(config(listener, Connections));
         var executor = Executors.newVirtualThreadPerTaskExecutor()) {
      long warmupStart = System.nanoTime();
      batch(client, listener.url(), file, length, Warmup, executor);
      long warmupNanos = System.nanoTime() - warmupStart;
      long[] latencies = batch(client, listener.url(), file, length, count, executor);
      long protocolConnections = counter.getAcceptedConnections();
      long elapsed = latencies[count];
      Arrays.sort(latencies, 0, count);
      result = new Sample(protocolConnections, peak.get(), count * 1e9 / elapsed,
          percentile(latencies, count, 0.50), percentile(latencies, count, 0.95),
          percentile(latencies, count, 0.99));
      System.out.printf(Locale.ROOT, "client-load scheme=%s body=%s mode=%s concurrency=%d pool=%d requests=%d warmup=%d " +
              "warmupMs=%.1f tcp=%d successfulTls=%d rps=%.1f p50ms=%.3f p95ms=%.3f p99ms=%.3f errors=0 heapLimit=%d%n",
          tls ? "https" : "http", application, keepAlive ? "keep-alive" : "cold", Concurrency, Connections, count,
          Warmup, warmupNanos / 1e6, result.tcpConnections(), tls ? protocolConnections : 0L, result.rps(),
          result.p50(), result.p95(), result.p99(), Runtime.getRuntime().maxMemory());
      assertEquals(counter.getAcceptedRequests(), (long) Warmup + count);
      client.close();
      awaitNoWorkers(counter);
    }
    return result;
  }

  private static long[] batch(HTTPClient client, String endpoint, Path file, long length, int count,
                              java.util.concurrent.ExecutorService executor) throws Exception {
    var gate = new CountDownLatch(1);
    var workers = new ArrayList<Future<?>>();
    long[] measurements = new long[count + 1];
    for (int i = 0; i < Math.min(Concurrency, count); i++) {
      int first = i;
      workers.add(executor.submit(() -> {
        assertTrue(Thread.currentThread().isVirtual());
        gate.await();
        for (int request = first; request < count; request += Concurrency) {
          long start = System.nanoTime();
          if (file == null) {
            assertEquals(ClientFailureTest.read(client, endpoint), "ok");
          } else {
            try (var response = client.post(endpoint).header(Headers.AcceptEncoding, "identity")
                .header(Headers.ContentType, "application/octet-stream").body(file).execute();
                 var body = response.bodyAsStream()) {
              assertEquals(response.statusCode(), 200);
              assertEquals(body.transferTo(OutputStream.nullOutputStream()), length);
            }
          }
          measurements[request] = System.nanoTime() - start;
        }
        return null;
      }));
    }
    long start = System.nanoTime();
    gate.countDown();
    for (var worker : workers) {
      worker.get(60, TimeUnit.SECONDS);
    }
    measurements[count] = System.nanoTime() - start;
    return measurements;
  }

  private static HTTPClientConfiguration config(Stage6Fixture.Listener listener, int connections) {
    var config = new HTTPClientConfiguration().withMaxConnections(connections).withMaxConnectionsPerHost(connections)
        .withMaxBufferedBodyBytes(1024).withPoolAcquireTimeout(Duration.ofSeconds(30));
    return listener.tls() ? config.withSSLContext(listener.trust()) : config;
  }

  private static void awaitNoWorkers(ThreadSafeCountingInstrumenter counter) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (counter.getWorkers() != 0 && System.nanoTime() - deadline < 0) {
      Thread.sleep(10);
    }
    assertEquals(counter.getWorkers(), 0L, "The client closed while the server listener was still running");
  }

  private static void fill(Path path, long size) throws Exception {
    Random random = new Random(6);
    byte[] block = new byte[8192];
    try (var output = Files.newOutputStream(path)) {
      for (long offset = 0; offset < size; offset += block.length) {
        random.nextBytes(block);
        output.write(block, 0, (int) Math.min(block.length, size - offset));
      }
    }
  }

  private static byte[] digest(Path path) throws Exception {
    try (var input = Files.newInputStream(path)) {
      return digest(input);
    }
  }

  private static byte[] digest(InputStream input) throws Exception {
    var digest = MessageDigest.getInstance("SHA-256");
    new DigestInputStream(input, digest).transferTo(OutputStream.nullOutputStream());
    return digest.digest();
  }

  private static double percentile(long[] measurements, int count, double rank) {
    return measurements[(int) Math.ceil(count * rank) - 1] / 1e6;
  }

  private static long usedHeap() {
    return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
  }

  private record Sample(long tcpConnections, int peakActive, double rps, double p50, double p95, double p99) {
  }
}
