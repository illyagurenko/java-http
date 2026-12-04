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
package io.fusionauth.http.client;

import java.net.URI;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

import io.fusionauth.http.client.internal.stage5.Credentials;
import io.fusionauth.http.client.internal.stage5.ProxySettings;

/**
 * Immutable configuration for one HTTP or SOCKS5 proxy.
 */
public final class ProxyConfiguration {
  private final ProxySettings settings;

  /**
   * Configures an HTTP proxy.
   *
   * @param host a DNS name or IP literal
   * @param port the proxy TCP port
   * @throws IllegalArgumentException if the host or port is invalid
   * @throws NullPointerException     if host is null
   */
  public ProxyConfiguration(String host, int port) {
    this(host, port, Type.HTTP);
  }

  /**
   * Configures a proxy of the specified type.
   *
   * @param host a DNS name or IP literal, without a scheme, port or path
   * @param port the proxy TCP port
   * @param type the proxy protocol
   * @throws IllegalArgumentException if the host or port is invalid
   * @throws NullPointerException     if host or type is null
   */
  public ProxyConfiguration(String host, int port, Type type) {
    settings = new ProxySettings(validateHost(host, port), port, Objects.requireNonNull(type, "type"), null, null);
  }

  private ProxyConfiguration(ProxySettings settings) {
    this.settings = settings;
  }

  /**
   * Configures a SOCKS5 proxy.
   *
   * @param host the proxy host
   * @param port the proxy TCP port
   * @return the proxy configuration
   * @throws IllegalArgumentException if the host or port is invalid
   * @throws NullPointerException     if host is null
   */
  public static ProxyConfiguration socks(String host, int port) {
    return new ProxyConfiguration(host, port, Type.SOCKS5);
  }

  /**
   * Adds authentication for an HTTP proxy. Basic credentials are reversible on the connection to the proxy,
   * including when the origin uses HTTPS.
   *
   * @param authenticator the HTTP proxy authenticator
   * @return a configuration with this authenticator
   * @throws IllegalStateException for a SOCKS5 proxy
   * @throws NullPointerException  if authenticator is null
   */
  public ProxyConfiguration withAuthenticator(Authenticator authenticator) {
    if (settings.type() != Type.HTTP) {
      throw new IllegalStateException("HTTP authentication requires an HTTP proxy");
    }
    return new ProxyConfiguration(new ProxySettings(settings.host(), settings.port(), settings.type(),
        Objects.requireNonNull(authenticator, "authenticator"), null));
  }

  /**
   * Sets preemptive Basic credentials for HTTP or username/password authentication for SOCKS5.
   * Both methods expose credentials to the proxy and require a trusted network.
   *
   * @param username the user name
   * @param password the password, copied by the configuration
   * @return a configuration with these credentials
   * @throws IllegalArgumentException for invalid credentials
   * @throws NullPointerException     if a credential is null
   */
  public ProxyConfiguration withCredentials(String username, char[] password) {
    if (settings.type() == Type.HTTP) {
      return withAuthenticator(new BasicAuthenticator(username, password).preemptive());
    }
    Credentials credentials = new Credentials(username, password);
    validateSocks(credentials);
    return new ProxyConfiguration(new ProxySettings(settings.host(), settings.port(), settings.type(), null, credentials));
  }

  @Override
  public String toString() {
    return settings.toString();
  }

  ProxySettings snapshot() {
    return settings;
  }

  private static String validateHost(String host, int port) {
    Objects.requireNonNull(host, "host");
    if (port < 1 || port > 65_535 || host.isEmpty()) {
      throw new IllegalArgumentException("Invalid proxy host or port");
    }
    String authority = host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host;
    URI uri = URI.create("http://" + authority + ":" + port);
    if (!authority.equals(uri.getHost()) || uri.getRawUserInfo() != null || !uri.getRawPath().isEmpty() ||
        uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getPort() != port) {
      throw new IllegalArgumentException("Invalid proxy host");
    }
    return authority.indexOf(':') >= 0 ? authority : authority.toLowerCase(Locale.ROOT);
  }

  private static void validateSocks(Credentials credentials) {
    try {
      int nameLength = Credentials.encode(credentials.username(), StandardCharsets.UTF_8).length;
      byte[] secret = credentials.password(StandardCharsets.UTF_8);
      int secretLength = secret.length;
      Arrays.fill(secret, (byte) 0);
      if (nameLength < 1 || nameLength > 255 || secretLength < 1 || secretLength > 255) {
        throw new IllegalArgumentException("SOCKS5 credentials require 1 to 255 UTF-8 bytes per field");
      }
    } catch (CharacterCodingException e) {
      throw new IllegalArgumentException("Invalid SOCKS5 credentials", e);
    }
  }

  /**
   * Protocol used to communicate with the proxy.
   */
  public enum Type {
    /**
     * HTTP forwarding and CONNECT tunnels.
     */
    HTTP,
    /**
     * SOCKS version 5 TCP tunnels.
     */
    SOCKS5
  }
}
