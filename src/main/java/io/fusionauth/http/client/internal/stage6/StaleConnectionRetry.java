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
package io.fusionauth.http.client.internal.stage6;

import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.SocketException;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.internal.stage1.ClientRequest;

/**
 * Tracks whether a response has begun on a previously used connection.
 */
public final class StaleConnectionRetry extends FilterInputStream {
  private boolean receivedBytes;

  public StaleConnectionRetry(InputStream input) {
    super(input);
  }

  public static boolean permitted(ClientRequest request) {
    HTTPMethod method = request.method();
    return (method.is(HTTPMethod.GET) || method.is(HTTPMethod.HEAD) || method.is(HTTPMethod.OPTIONS) ||
        method.is(HTTPMethod.PUT) || method.is(HTTPMethod.DELETE)) && (request.body() == null || request.body().repeatable());
  }

  public boolean isStale(IOException failure) {
    return !receivedBytes && (failure instanceof EOFException || failure instanceof SocketException);
  }

  @Override
  public int read() throws IOException {
    int value = in.read();
    receivedBytes |= value >= 0;
    return value;
  }

  @Override
  public int read(byte[] bytes, int offset, int count) throws IOException {
    int read = in.read(bytes, offset, count);
    receivedBytes |= read > 0;
    return read;
  }
}
