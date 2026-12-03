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
package io.fusionauth.http.client.stage3;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import io.fusionauth.http.BaseTest;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.security.SecurityTools;
import sun.security.x509.X509CertImpl;
import sun.security.x509.X500Name;

final class TLSFixture extends BaseTest {
  static final InetAddress Loopback = InetAddress.getLoopbackAddress();

  final Certificate leaf;
  final PrivateKey key;
  final SSLContext serverContext;
  final SSLContext clientContext;

  TLSFixture() throws Exception {
    var pair = generateNewRSAKeyPair();
    var info = generateCertInfo(pair.getPublic(), "localhost");
    info.setIssuer(new X500Name("CN=localhost"));
    var issuer = X509CertImpl.newSigned(info, pair.getPrivate(), "SHA256withRSA");
    var certificate = signCertificate(issuer, pair.getPrivate(), info, false);
    leaf = SecurityTools.parseCertificate(pem("CERTIFICATE", certificate.getEncoded()));
    key = SecurityTools.parsePrivateKey(pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
    serverContext = SecurityTools.serverContext(leaf, key);
    clientContext = SecurityTools.clientContext(leaf);
  }

  static ServerSocket listen() throws IOException {
    return new ServerSocket(0, 10, Loopback);
  }

  static String url(ServerSocket server) {
    return "https://localhost:" + server.getLocalPort() + "/";
  }

  static void readHeaders(InputStream input) throws IOException {
    int matched = 0;
    byte[] delimiters = {'\r', '\n', '\r', '\n'};
    while (matched < delimiters.length) {
      int value = input.read();
      if (value == -1) {
        throw new EOFException("Peer closed before the HTTP headers");
      }
      matched = value == delimiters[matched] ? matched + 1 : value == '\r' ? 1 : 0;
    }
  }

  static <T> FutureTask<T> start(Callable<T> callable) {
    FutureTask<T> future = new FutureTask<>(callable);
    Thread.startVirtualThread(future);
    return future;
  }

  HTTPClientConfiguration configuration() {
    return new HTTPClientConfiguration().withSSLContext(clientContext);
  }

  SSLSocket serverSocket(java.net.Socket raw, String version) throws IOException {
    SSLSocket socket = (SSLSocket) serverContext.getSocketFactory().createSocket(raw, "localhost", raw.getPort(), false);
    socket.setUseClientMode(false);
    socket.setEnabledProtocols(new String[]{version});
    socket.setSoTimeout(5_000);
    return socket;
  }

  private static String pem(String type, byte[] bytes) {
    return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder().encodeToString(bytes) + "\n-----END " + type + "-----";
  }
}
