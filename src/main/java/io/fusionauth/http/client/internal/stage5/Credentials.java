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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.util.Arrays;
import java.util.Objects;

public final class Credentials {
  private final char[] password;
  private final String username;

  public Credentials(String username, char[] password) {
    this.username = Objects.requireNonNull(username, "username");
    this.password = Objects.requireNonNull(password, "password").clone();
    if (username.isEmpty() || username.codePoints().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("Invalid username");
    }
    for (char ch : this.password) {
      if (Character.isISOControl(ch)) {
        throw new IllegalArgumentException("Invalid character in password");
      }
    }
  }

  public String username() {
    return username;
  }

  public byte[] password(Charset charset) throws CharacterCodingException {
    ByteBuffer encoded = charset.newEncoder().encode(CharBuffer.wrap(password));
    byte[] result = new byte[encoded.remaining()];
    encoded.get(result);
    if (encoded.hasArray()) {
      Arrays.fill(encoded.array(), (byte) 0);
    }
    return result;
  }

  public static byte[] encode(String text, Charset charset) throws CharacterCodingException {
    ByteBuffer encoded = charset.newEncoder().encode(CharBuffer.wrap(text));
    byte[] result = new byte[encoded.remaining()];
    encoded.get(result);
    return result;
  }
}
