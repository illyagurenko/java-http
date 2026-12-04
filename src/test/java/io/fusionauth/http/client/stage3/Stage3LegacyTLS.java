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

import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import javax.net.ssl.SSLException;

import io.fusionauth.http.client.HTTPClient;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;

public final class Stage3LegacyTLS {
  private static final String Cipher = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA";

  public static void main(String[] args) throws Exception {
    Set<String> incompatible = Set.of("TLSv1", "TLSv1.1", "rsa_pkcs1_sha1 usage HandshakeSignature",
                                      "ecdsa_sha1 usage HandshakeSignature");
    String property = "jdk.tls.disabledAlgorithms";
    String policy = Arrays.stream(Security.getProperty(property).split(","))
        .map(String::trim)
        .filter(rule -> !incompatible.contains(rule))
        .collect(Collectors.joining(", "));
    Security.setProperty(property, policy);
    exchange(args[0], new TLSFixture(), true);
  }

  static void exchange(String version, TLSFixture fixture, boolean accepted) throws Exception {
    try (ServerSocket server = TLSFixture.listen();
         HTTPClient client = new HTTPClient(fixture.configuration().withTlsProtocols(version))) {
      var peer = TLSFixture.start(() -> {
        try (Socket raw = server.accept(); var socket = fixture.serverSocket(raw, version)) {
          socket.setEnabledCipherSuites(new String[]{Cipher});
          if (!accepted) {
            assertThrows(java.io.IOException.class, socket::startHandshake);
          } else {
            socket.startHandshake();
            assertEquals(socket.getSession().getProtocol(), version);
            assertEquals(socket.getSession().getCipherSuite(), Cipher);
            TLSFixture.readHeaders(socket.getInputStream());
            socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
            assertEquals(socket.getInputStream().read(), -1);
          }
        }
        return null;
      });
      if (accepted) {
        try (var response = client.get(TLSFixture.url(server))) {
          assertEquals(response.bodyAsString(), "ok");
        }
        client.close();
      } else {
        assertThrows(SSLException.class, () -> client.get(TLSFixture.url(server)));
      }
      peer.get(5, TimeUnit.SECONDS);
    }
  }
}
