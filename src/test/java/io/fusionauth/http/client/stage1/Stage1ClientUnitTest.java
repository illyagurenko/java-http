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
package io.fusionauth.http.client.stage1;

import java.io.IOException;
import java.time.Duration;
import java.util.stream.IntStream;

import io.fusionauth.http.HTTPMethod;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.expectThrows;

public class Stage1ClientUnitTest {
  private static final String[][] InvalidHeaders = {
        {"", "value"},
        {"Invalid Name", "value"},
        {"Ž", "value"},
        {"X-Test", "line\nnext"},
        {"X-Test", "line\rnext"},
        {"X-Test", "\u0000"},
        {"X-Test", "\u007f"},
        {"X-Test", "🧪"},
        {"host", "another.example"},
        {"Content-Length", "0"},
        {"transfer-encoding", "chunked"},
        {"Connection", "keep-alive"}
  };

  private static final String[] InvalidUrls = {
      "/relative", "https://localhost/", "http:/relative", "http://user@localhost/",
      "http://localhost:0/", "http://localhost:65536/", "http://localhost:/", "http://local host/"
  };

  @DataProvider
  public Object[][] invalidHeaders() {
    return indices(InvalidHeaders.length);
  }

  @DataProvider
  public Object[][] invalidUrls() {
    return indices(InvalidUrls.length);
  }

  @Test
  public void configurationValidation() {
    HTTPClientConfiguration config = new HTTPClientConfiguration();
    assertSame(config.withConnectTimeout(Duration.ofNanos(1)), config);
    assertSame(config.withReadTimeout(Duration.ofMillis(Integer.MAX_VALUE)), config);
    assertSame(config.withMaxBufferedBodyBytes(0), config);
    expectThrows(IllegalArgumentException.class, () -> config.withConnectTimeout(Duration.ZERO));
    expectThrows(IllegalArgumentException.class, () -> config.withReadTimeout(Duration.ofSeconds(-1)));
    expectThrows(IllegalArgumentException.class, () -> config.withReadTimeout(Duration.ofSeconds(Long.MAX_VALUE)));
    expectThrows(IllegalArgumentException.class, () -> config.withMaxBufferedBodyBytes(-1));
  }

  @Test(dataProvider = "invalidHeaders")
  public void rejectsInvalidHeaders(int index) {
    String[] field = InvalidHeaders[index];
    try (HTTPClient client = new HTTPClient()) {
      expectThrows(IllegalArgumentException.class, () -> client.post("http://localhost/").header(field[0], field[1]));
    }
  }

  @Test(dataProvider = "invalidUrls")
  public void rejectsInvalidUrls(int index) {
    try (HTTPClient client = new HTTPClient()) {
      expectThrows(IllegalArgumentException.class, () -> client.request(HTTPMethod.GET, InvalidUrls[index]));
    }
  }

  @Test
  public void rejectsUnsupportedMethodAndClosedClient() {
    try (HTTPClient client = new HTTPClient()) {
      expectThrows(IllegalArgumentException.class, () -> client.request(HTTPMethod.CONNECT, "http://localhost/"));
      client.close();
      client.close();
      expectThrows(IOException.class, () -> client.get("http://localhost/"));
    }
  }

  static Object[][] indices(int size) {
    return IntStream.range(0, size).mapToObj(index -> new Object[]{index}).toArray(Object[][]::new);
  }
}
