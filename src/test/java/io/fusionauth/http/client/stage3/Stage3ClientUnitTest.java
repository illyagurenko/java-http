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

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.internal.stage1.ClientRequest;
import io.fusionauth.http.client.internal.stage1.RequestWriter;
import io.fusionauth.http.client.internal.stage3.SSLEngineFactory;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;

public class Stage3ClientUnitTest {
  @Test
  public void engineUsesClientModeHttpsIdentitySniAndAlpn() throws Exception {
    var factory = new SSLEngineFactory(null, List.of("TLSv1.3", "TLSv1.2"));
    var create = method(SSLEngineFactory.class, "create", String.class, int.class);
    var dns = (SSLEngine) invoke(create, factory, "example.com", 8443);
    assertTrue(dns.getUseClientMode());
    assertEquals(dns.getPeerHost(), "example.com");
    assertEquals(dns.getPeerPort(), 8443);
    assertEquals(dns.getEnabledProtocols(), new String[]{"TLSv1.3", "TLSv1.2"});
    var options = dns.getSSLParameters();
    assertEquals(options.getEndpointIdentificationAlgorithm(), "HTTPS");
    assertEquals(options.getApplicationProtocols(), new String[]{"http/1.1"});
    assertEquals(options.getServerNames(), List.of(new SNIHostName("example.com")));
    for (String host : List.of("127.0.0.1", "[::1]", "[fe80::1%12]")) {
      var ip = (SSLEngine) invoke(create, factory, host, 443);
      assertTrue(ip.getSSLParameters().getServerNames().isEmpty());
    }
  }

  @Test
  public void rejectsInvalidTlsConfigurationAndCopiesProtocolArray() throws Exception {
    var config = new HTTPClientConfiguration();
    assertThrows(IllegalArgumentException.class, config::withTlsProtocols);
    assertThrows(IllegalArgumentException.class, () -> config.withTlsProtocols("SSLv3"));
    assertThrows(IllegalArgumentException.class, () -> config.withTlsProtocols("TLSv1.2", "TLSv1.2"));
    assertThrows(NullPointerException.class, () -> config.withTlsProtocols("TLSv1.3", null));
    assertThrows(NullPointerException.class, () -> config.withSSLContext(null));
    assertThrows(IllegalArgumentException.class, () -> config.withTlsHandshakeTimeout(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> config.withTlsHandshakeTimeout(Duration.ofDays(30)));
    String[] protocols = {"TLSv1.2"};
    List<String> copied = SSLEngineFactory.validateProtocols(protocols);
    protocols[0] = "TLSv1";
    assertEquals(copied, List.of("TLSv1.2"));
  }

  @Test
  public void checksNegotiatedApplicationProtocol() throws Exception {
    var verify = method(SSLEngineFactory.class, "verifyApplicationProtocol", String.class);
    invoke(verify, null, "");
    invoke(verify, null, "http/1.1");
    assertThrows(SSLException.class, () -> invoke(verify, null, "h2"));
  }

  @Test
  public void usesHttpsDefaultPortAndSerializesNonDefaultPort() throws Exception {
    assertEquals(ClientRequest.port(URI.create("HTTPS://localhost")), 443);
    for (String authority : List.of("localhost", "localhost:443", "localhost:80", "[::1]:8443")) {
      var uri = URI.create("https://" + authority + "/");
      var output = new ByteArrayOutputStream();
      RequestWriter.write(new ClientRequest(HTTPMethod.GET, uri, List.of(), null), output);
      String host = authority.equals("localhost:443") ? "localhost" : authority;
      assertEquals(output.toString(StandardCharsets.US_ASCII), "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
    }
  }

  @Test
  public void growsBuffersWithoutLosingPendingDataAndBoundsCapacity() throws Exception {
    Class<?> stream = Class.forName("io.fusionauth.http.client.internal.stage3.TLSStream");
    var grow = method(stream, "grow", ByteBuffer.class, int.class);
    var original = ByteBuffer.allocate(4).putInt(1234);
    var expanded = (ByteBuffer) invoke(grow, null, original, 8);
    assertEquals(expanded.position(), 4);
    assertEquals(expanded.getInt(0), 1234);
    assertTrue(expanded.remaining() >= 8);
    assertThrows(SSLException.class, () -> invoke(grow, null, expanded, 256 * 1024));
  }

  @Test
  public void acceptsHandshakeTransitionsAndRejectsStalledEngine() throws Exception {
    Class<?> stream = Class.forName("io.fusionauth.http.client.internal.stage3.TLSStream");
    var check = method(stream, "requireProgress", HandshakeStatus.class, SSLEngineResult.class);
    invoke(check, null, HandshakeStatus.NEED_UNWRAP, new SSLEngineResult(Status.OK, HandshakeStatus.NEED_UNWRAP, 4, 0));
    invoke(check, null, HandshakeStatus.NEED_UNWRAP_AGAIN, new SSLEngineResult(Status.OK, HandshakeStatus.NEED_TASK, 0, 0));
    invoke(check, null, HandshakeStatus.NEED_WRAP, new SSLEngineResult(Status.OK, HandshakeStatus.FINISHED, 0, 0));
    assertThrows(SSLException.class, () -> invoke(check, null, HandshakeStatus.NEED_WRAP,
                                                 new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, 0, 0)));
  }

  private static Method method(Class<?> type, String name, Class<?>... parameters) throws NoSuchMethodException {
    Method method = type.getDeclaredMethod(name, parameters);
    method.setAccessible(true);
    return method;
  }

  private static Object invoke(Method method, Object instance, Object... args) throws Exception {
    try {
      return method.invoke(instance, args);
    } catch (InvocationTargetException e) {
      if (e.getCause() instanceof Exception cause) {
        throw cause;
      }
      throw e;
    }
  }
}
