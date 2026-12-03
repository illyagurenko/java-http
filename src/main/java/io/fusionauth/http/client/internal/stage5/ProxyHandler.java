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
package io.fusionauth.http.client.internal.stage5;

import java.io.DataInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.HTTPValues.Headers;
import io.fusionauth.http.HTTPValues.Protocols;
import io.fusionauth.http.client.ProxyConfiguration.Type;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.ResponseParser;
import io.fusionauth.http.client.internal.stage2.ClientSettings;
import io.fusionauth.http.client.internal.stage2.Route;

public final class ProxyHandler {
  public static final String Authorization = "Authorization";
  public static final String ProxyAuthenticate = "Proxy-Authenticate";
  public static final String ProxyAuthorization = "Proxy-Authorization";
  public static final String WWWAuthenticate = "WWW-Authenticate";
  public static final int OriginChallenge = 401;
  public static final int ProxyChallenge = 407;

  private ProxyHandler() {
  }

  public static void connectPlain(Socket socket, Route route, ClientSettings settings) throws IOException {
    open(socket, route, settings);
    if (route.proxy() != null && route.proxy().type() == Type.SOCKS5) {
      socks(new Phase(socket, settings), route);
    }
    socket.setSoTimeout(settings.readTimeoutMillis());
  }

  public static void connectTls(Route route, ClientSettings settings, SocketFactory sockets) throws IOException {
    ProxySettings proxy = route.proxy();
    if (proxy == null || proxy.type() == Type.SOCKS5) {
      Socket socket = sockets.open();
      open(socket, route, settings);
      if (proxy != null) {
        socks(new Phase(socket, settings), route);
      }
      return;
    }

    String authority = route.host() + ":" + route.port();
    URI destination = URI.create("https://" + authority);
    var connect = new ClientRequest(HTTPMethod.CONNECT, destination, List.of(), null);
    var authentication = new AuthExchange(proxy.authenticator(), AuthExchange.context(connect, authority, true));
    authentication.start();
    while (true) {
      Socket socket = sockets.open();
      open(socket, route, settings);
      var phase = new Phase(socket, settings);
      StringBuilder request = new StringBuilder(HTTPMethod.CONNECT.name()).append(' ').append(authority)
          .append(' ').append(Protocols.HTTTP1_1).append("\r\n").append(Headers.Host).append(": ").append(authority).append("\r\n");
      if (authentication.header() != null) {
        request.append(ProxyAuthorization).append(": ").append(authentication.header()).append("\r\n");
      }
      request.append("\r\n");
      phase.write(request.toString().getBytes(StandardCharsets.ISO_8859_1));
      var head = ResponseParser.readHead(phase.input);
      if (head.statusCode() == 200) {
        return;
      }
      if (head.statusCode() > 200 && head.statusCode() < 300) {
        throw new ProtocolException("Expected 200 from the HTTP CONNECT proxy");
      }
      if (head.statusCode() == ProxyChallenge &&
          authentication.retry(head.headers().getOrDefault(ProxyAuthenticate, List.of()), true)) {
        socket.close();
        continue;
      }
      phase.normalReads();
      throw new TunnelRejected(head, phase.input);
    }
  }

  public static boolean forwardsHttp(Route route) {
    return route.scheme().equals("http") && route.proxy() != null && route.proxy().type() == Type.HTTP;
  }

  public static String absoluteTarget(URI uri, String originTarget) {
    return uri.getScheme() + "://" + uri.getRawAuthority() + originTarget;
  }

  private static void open(Socket socket, Route route, ClientSettings settings) throws IOException {
    ProxySettings proxy = route.proxy();
    var address = proxy == null ? new InetSocketAddress(route.host(), route.port()) :
        new InetSocketAddress(proxy.host(), proxy.port());
    socket.connect(address, settings.connectTimeoutMillis());
  }

  private static void socks(Phase phase, Route route) throws IOException {
    var reply = new DataInputStream(phase.input);
    Credentials credentials = route.proxy().credentials();
    byte method = (byte) (credentials == null ? 0 : 2);
    phase.write(new byte[]{5, 1, method});
    if (reply.readUnsignedByte() != 5 || reply.readUnsignedByte() != method) {
      throw new ProtocolException("SOCKS5 proxy rejected the configured authentication method");
    }
    if (credentials != null) {
      password(phase, reply, credentials);
    }

    byte[] address = socksAddress(route.host());
    ByteBuffer request = ByteBuffer.allocate(3 + address.length + 2);
    request.put((byte) 5).put((byte) 1).put((byte) 0).put(address).putShort((short) route.port());
    phase.write(request.array());
    int version = reply.readUnsignedByte();
    int status = reply.readUnsignedByte();
    int reserved = reply.readUnsignedByte();
    int type = reply.readUnsignedByte();
    if (version != 5 || reserved != 0) {
      throw new ProtocolException("Invalid SOCKS5 reply");
    }
    if (status != 0) {
      throw new ProtocolException("SOCKS5 CONNECT failed with reply code " + status);
    }
    int length = switch (type) {
      case 1 -> 4;
      case 4 -> 16;
      case 3 -> reply.readUnsignedByte();
      default -> throw new ProtocolException("Invalid SOCKS5 bound address");
    };
    if (length == 0) {
      throw new ProtocolException("Empty SOCKS5 bound address");
    }
    reply.readFully(new byte[length + 2]);
  }

  private static byte[] socksAddress(String host) throws IOException {
    if (host.startsWith("[") || host.chars().allMatch(ch -> ch == '.' || ch >= '0' && ch <= '9')) {
      int zone = host.indexOf('%');
      String literal = host.startsWith("[") ? host.substring(1, zone >= 0 ? zone : host.length() - 1) : host;
      byte[] ip = InetAddress.getByName(literal).getAddress();
      return ByteBuffer.allocate(1 + ip.length).put((byte) (ip.length == 4 ? 1 : 4)).put(ip).array();
    }
    byte[] name = host.getBytes(StandardCharsets.US_ASCII);
    if (name.length == 0 || name.length > 255) {
      throw new ProtocolException("SOCKS5 destination name is too long");
    }
    return ByteBuffer.allocate(2 + name.length).put((byte) 3).put((byte) name.length).put(name).array();
  }

  private static void password(Phase phase, DataInputStream reply, Credentials credentials) throws IOException {
    byte[] name = Credentials.encode(credentials.username(), StandardCharsets.UTF_8);
    byte[] secret = credentials.password(StandardCharsets.UTF_8);
    byte[] packet = ByteBuffer.allocate(3 + name.length + secret.length).put((byte) 1).put((byte) name.length)
        .put(name).put((byte) secret.length).put(secret).array();
    try {
      phase.write(packet);
    } finally {
      Arrays.fill(secret, (byte) 0);
      Arrays.fill(packet, (byte) 0);
    }
    if (reply.readUnsignedByte() != 1 || reply.readUnsignedByte() != 0) {
      throw new ProtocolException("SOCKS5 proxy rejected the credentials");
    }
  }

  @FunctionalInterface
  public interface SocketFactory {
    Socket open() throws IOException;
  }

  public static final class TunnelRejected extends IOException {
    private final ResponseParser.Head head;
    private final transient InputStream input;

    private TunnelRejected(ResponseParser.Head head, InputStream input) {
      super("HTTP CONNECT rejected with status " + head.statusCode());
      this.head = head;
      this.input = input;
    }

    public ResponseParser.Result response(Consumer<Boolean> release, int limit) throws IOException {
      return ResponseParser.readBody(HTTPMethod.CONNECT, head, input, release, limit, true);
    }
  }

  private static final class Phase {
    private final InputStream input;
    private final ClientSettings settings;
    private final Socket socket;
    private long deadline;

    Phase(Socket socket, ClientSettings settings) throws IOException {
      this.socket = socket;
      this.settings = settings;
      deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(settings.readTimeoutMillis());
      input = new FilterInputStream(socket.getInputStream()) {
        @Override
        public int read() throws IOException {
          beforeRead();
          return in.read();
        }

        @Override
        public int read(byte[] bytes, int offset, int count) throws IOException {
          beforeRead();
          return in.read(bytes, offset, count);
        }
      };
    }

    void normalReads() throws IOException {
      deadline = 0;
      socket.setSoTimeout(settings.readTimeoutMillis());
    }

    void write(byte[] packet) throws IOException {
      long budget = Math.min(TimeUnit.MILLISECONDS.toNanos(settings.writeTimeoutMillis()), remaining());
      var writing = new AtomicBoolean(true);
      var timeout = Timer.Executor.schedule(() -> {
        if (writing.compareAndSet(true, false)) {
          try {
            socket.close();
          } catch (IOException ignored) {
            // The negotiation is already being abandoned.
          }
        }
      }, budget, TimeUnit.NANOSECONDS);
      IOException failure = null;
      boolean timely;
      try {
        socket.getOutputStream().write(packet);
      } catch (IOException e) {
        failure = e;
      } finally {
        timely = writing.compareAndSet(true, false);
        timeout.cancel(false);
      }
      if (!timely) {
        var expired = new SocketTimeoutException("Timed out writing proxy negotiation");
        if (failure != null) {
          expired.initCause(failure);
        }
        throw expired;
      }
      if (failure != null) {
        throw failure;
      }
    }

    private void beforeRead() throws IOException {
      if (deadline != 0) {
        socket.setSoTimeout((int) (1 + (remaining() - 1) / 1_000_000));
      }
    }

    private long remaining() throws SocketTimeoutException {
      long nanos = deadline - System.nanoTime();
      if (nanos <= 0) {
        throw new SocketTimeoutException("Timed out negotiating with the proxy");
      }
      return nanos;
    }
  }

  private static final class Timer {
    static final ScheduledThreadPoolExecutor Executor =
        new ScheduledThreadPoolExecutor(1, Thread.ofPlatform().daemon().name("java-http-proxy-timer").factory());

    static {
      Executor.setRemoveOnCancelPolicy(true);
      Executor.setKeepAliveTime(15, TimeUnit.SECONDS);
      Executor.allowCoreThreadTimeOut(true);
    }
  }
}
