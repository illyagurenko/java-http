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
package io.fusionauth.http.client.internal.stage2;

import java.util.Map;

import io.fusionauth.http.client.Authenticator;
import io.fusionauth.http.client.CookieStore;
import io.fusionauth.http.client.internal.stage3.SSLEngineFactory;
import io.fusionauth.http.client.internal.stage5.Origin;
import io.fusionauth.http.client.internal.stage5.ProxySettings;

/** Snapshot of client configuration used during request execution. */
public record ClientSettings(int connectTimeoutMillis, int readTimeoutMillis, int writeTimeoutMillis, int poolAcquireTimeoutMillis,
                             int idleConnectionTimeoutMillis, int maxBufferedBodyBytes, int maxConnections, int maxConnectionsPerHost,
                             SSLEngineFactory sslEngineFactory, int tlsHandshakeTimeoutMillis, boolean followRedirects,
                             int maxRedirects, CookieStore cookieStore, Map<Origin, Authenticator> authenticators,
                             ProxySettings proxy) {
}
