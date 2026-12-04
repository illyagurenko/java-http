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

import java.io.IOException;
import java.nio.ByteBuffer;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;

final class TLSStream {
  private static final int MaxBufferBytes = 256 * 1024;

  private final ByteBuffer empty = ByteBuffer.allocate(0);
  private final SSLEngine engine;
  private final TLSConnection connection;
  // Incoming ciphertext and decoded plaintext stay in read mode between operations.
  private ByteBuffer incoming;
  private ByteBuffer outgoing;
  private ByteBuffer plaintext;

  TLSStream(SSLEngine engine, TLSConnection connection) throws SSLException {
    this.engine = engine;
    this.connection = connection;
    incoming = allocate(engine.getSession().getPacketBufferSize()).flip();
    outgoing = allocate(engine.getSession().getPacketBufferSize());
    plaintext = allocate(engine.getSession().getApplicationBufferSize()).flip();
  }

  void closeOutbound() throws IOException {
    if (!engine.isOutboundDone()) {
      engine.closeOutbound();
      while (true) {
        outgoing.clear();
        SSLEngineResult result = engine.wrap(empty, outgoing);
        if (result.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW) {
          outgoing = grow(outgoing, engine.getSession().getPacketBufferSize());
        } else {
          connection.writeAlert(outgoing.flip());
          return;
        }
      }
    }
  }

  void handshake(long deadline) throws IOException {
    engine.beginHandshake();
    driveHandshake(deadline);
    connection.checkDeadline(deadline, "negotiating TLS");
    if (engine.isInboundDone() || engine.isOutboundDone()) {
      throw new SSLHandshakeException("The peer closed TLS during the handshake");
    }
    SSLEngineFactory.verifyApplicationProtocol(engine.getApplicationProtocol());
  }

  int read(ByteBuffer target, long deadline) throws IOException {
    while (!plaintext.hasRemaining()) {
      connection.checkDeadline(deadline, "reading TLS application data");
      if (engine.isInboundDone()) {
        return -1;
      }
      driveHandshake(deadline);
      if (!plaintext.hasRemaining() && !engine.isInboundDone()) {
        unwrap(HandshakeStatus.NOT_HANDSHAKING, deadline);
      }
    }

    int count = Math.min(target.remaining(), plaintext.remaining());
    target.put(plaintext.slice(plaintext.position(), count));
    plaintext.position(plaintext.position() + count);
    return count;
  }

  void write(ByteBuffer source, long deadline) throws IOException {
    while (source.hasRemaining()) {
      connection.checkDeadline(deadline, "writing TLS application data");
      driveHandshake(deadline);
      if (engine.isInboundDone() || engine.isOutboundDone()) {
        throw new SSLException("Cannot send HTTP data over a closed TLS session");
      }
      wrap(source, HandshakeStatus.NOT_HANDSHAKING, deadline);
    }
    driveHandshake(deadline);
  }

  private void driveHandshake(long deadline) throws IOException {
    while (true) {
      HandshakeStatus status = engine.getHandshakeStatus();
      switch (status) {
        case NEED_WRAP -> {
          if (engine.isOutboundDone()) {
            return;
          }
          wrap(empty, status, deadline);
        }
        case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> {
          if (engine.isInboundDone()) {
            return;
          }
          unwrap(status, deadline);
        }
        case NEED_TASK -> {
          connection.runTasks(engine, deadline);
          if (engine.getHandshakeStatus() == HandshakeStatus.NEED_TASK) {
            throw new SSLException("TLS delegated tasks did not advance the handshake");
          }
        }
        case FINISHED, NOT_HANDSHAKING -> {
          return;
        }
      }
    }
  }

  private void receive(long deadline) throws IOException {
    incoming.compact();
    int packetSize = engine.getSession().getPacketBufferSize();
    if (!incoming.hasRemaining() || packetSize > incoming.capacity()) {
      incoming = grow(incoming, Math.max(1, packetSize - incoming.position()));
    }
    if (connection.readNetwork(incoming, deadline) == -1) {
      // JSSE throws on truncation. Some providers permit closeInbound, so enforce this contract here too.
      SSLException eof = new SSLException("TLS peer closed TCP without close_notify");
      try {
        engine.closeInbound();
      } catch (SSLException cause) {
        eof.initCause(cause);
      }
      throw eof;
    }
    incoming.flip();
  }

  private void unwrap(HandshakeStatus before, long deadline) throws IOException {
    connection.checkDeadline(deadline, "unwrapping TLS records");
    if (!incoming.hasRemaining() && before != HandshakeStatus.NEED_UNWRAP_AGAIN) {
      receive(deadline);
    }
    plaintext.compact();
    try {
      SSLEngineResult result = engine.unwrap(incoming, plaintext);
      switch (result.getStatus()) {
        case BUFFER_OVERFLOW -> plaintext = grow(plaintext, engine.getSession().getApplicationBufferSize());
        case BUFFER_UNDERFLOW -> {
          if (result.getHandshakeStatus() == before) {
            receive(deadline);
          }
        }
        case OK -> requireProgress(before, result);
        case CLOSED -> {
          if (!engine.isInboundDone()) {
            throw new SSLException("TLS engine closed without completing inbound shutdown");
          }
        }
      }
    } finally {
      plaintext.flip();
    }
  }

  private void wrap(ByteBuffer source, HandshakeStatus before, long deadline) throws IOException {
    connection.checkDeadline(deadline, "wrapping TLS records");
    outgoing.clear();
    SSLEngineResult result = engine.wrap(source, outgoing);
    connection.writeNetwork(outgoing.flip(), deadline);
    switch (result.getStatus()) {
      case BUFFER_OVERFLOW -> outgoing = grow(outgoing.clear(), engine.getSession().getPacketBufferSize());
      case BUFFER_UNDERFLOW -> throw new SSLException("Unexpected TLS underflow while wrapping data");
      case OK -> requireProgress(before, result);
      case CLOSED -> {
        if (before == HandshakeStatus.NOT_HANDSHAKING) {
          throw new SSLException("TLS engine closed while writing HTTP data");
        }
      }
    }
  }

  private static ByteBuffer allocate(int size) throws SSLException {
    if (size <= 0 || size > MaxBufferBytes) {
      throw new SSLException("TLS buffer size is outside the supported range: " + size);
    }
    return ByteBuffer.allocate(size);
  }

  private static ByteBuffer grow(ByteBuffer buffer, int minimum) throws SSLException {
    int available = MaxBufferBytes - buffer.position();
    if (buffer.capacity() == MaxBufferBytes || minimum > available) {
      throw new SSLException("TLS buffer limit exceeded");
    }
    int size = Math.max(buffer.position() + minimum, Math.min(MaxBufferBytes, buffer.capacity() * 2));
    return allocate(size).put(buffer.flip());
  }

  private static void requireProgress(HandshakeStatus before, SSLEngineResult result) throws SSLException {
    if (result.bytesConsumed() == 0 && result.bytesProduced() == 0 && result.getHandshakeStatus() == before) {
      throw new SSLException("TLS engine made no progress in " + before);
    }
  }
}
