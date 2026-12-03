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

import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;

public final class SSLEngineFactory {
  private static final String HTTP11 = "http/1.1";
  private static final Set<String> Protocols = Set.of("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3");

  private final SSLContext context;
  private final List<String> protocols;

  public SSLEngineFactory(SSLContext context, List<String> protocols) {
    this.context = context == null ? defaultContext() : context;
    this.protocols = List.copyOf(protocols);
  }

  public static List<String> validateProtocols(String... protocols) {
    List<String> versions = List.of(protocols);
    if (versions.isEmpty() || !Protocols.containsAll(versions) || new HashSet<>(versions).size() != versions.size()) {
      throw new IllegalArgumentException("Expected one or more distinct TLS versions from TLSv1 through TLSv1.3");
    }
    return versions;
  }

  SSLEngine create(String host, int port) throws SSLException {
    // URI preserves IPv6 brackets and a possible zone identifier. Neither is part of the certificate identity.
    if (host.startsWith("[")) {
      host = host.substring(1, host.length() - 1);
    }
    int zone = host.indexOf('%');
    if (zone >= 0) {
      host = host.substring(0, zone);
    }
    SSLEngine engine = context.createSSLEngine(host, port);
    engine.setUseClientMode(true);
    if (!Arrays.asList(engine.getSupportedProtocols()).containsAll(protocols)) {
      throw new SSLException("The SSL context provider does not support the configured TLS versions: " + protocols);
    }

    var parameters = engine.getSSLParameters();
    parameters.setProtocols(protocols.toArray(String[]::new));
    parameters.setEndpointIdentificationAlgorithm("HTTPS");
    parameters.setApplicationProtocols(new String[]{HTTP11});
    boolean ipLiteral = host.indexOf(':') >= 0 || host.chars().allMatch(ch -> ch == '.' || ch >= '0' && ch <= '9');
    String dnsName = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
    parameters.setServerNames(ipLiteral ? List.of() : List.of(new SNIHostName(dnsName)));
    engine.setSSLParameters(parameters);
    return engine;
  }

  static void verifyApplicationProtocol(String protocol) throws SSLException {
    if (!protocol.isEmpty() && !HTTP11.equals(protocol)) {
      throw new SSLException("Unsupported TLS application protocol: " + protocol);
    }
  }

  private static SSLContext defaultContext() {
    try {
      return SSLContext.getDefault();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("The JVM default SSL context is unavailable", e);
    }
  }
}
