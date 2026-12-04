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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.fusionauth.http.client.AuthenticationChallenge;
import io.fusionauth.http.client.internal.stage1.RequestWriter;

public final class ChallengeParser {
  private ChallengeParser() {
  }

  public static List<AuthenticationChallenge> parse(List<String> fields) {
    var challenges = new ArrayList<AuthenticationChallenge>();
    for (String field : fields) {
      parseField(field, challenges);
    }
    return List.copyOf(challenges);
  }

  private static void parseField(String field, List<AuthenticationChallenge> output) {
    String scheme = null;
    Map<String, String> parameters = new LinkedHashMap<>();
    boolean valid = true;
    boolean token68 = false;
    int start = 0;
    while (start < field.length()) {
      int end = segmentEnd(field, start);
      if (end < 0) {
        return;
      }
      String segment = field.substring(start, end).trim();
      start = end + 1;
      if (segment.isEmpty()) {
        continue;
      }

      int tokenEnd = tokenEnd(segment);
      String rest = segment.substring(tokenEnd).trim();
      if (rest.startsWith("=") && scheme != null) {
        valid &= !token68 && addParameter(segment, parameters);
        continue;
      }
      if (scheme != null && valid) {
        output.add(new AuthenticationChallenge(scheme, parameters));
      }
      scheme = tokenEnd == 0 ? null : segment.substring(0, tokenEnd);
      parameters = new LinkedHashMap<>();
      token68 = !rest.isEmpty() && rest.matches("[a-zA-Z0-9._~+/-]+=*");
      valid = scheme != null && (tokenEnd == segment.length() || whitespace(segment.charAt(tokenEnd))) &&
          (rest.isEmpty() || token68 || addParameter(rest, parameters));
    }
    if (scheme != null && valid) {
      output.add(new AuthenticationChallenge(scheme, parameters));
    }
  }

  private static boolean addParameter(String text, Map<String, String> parameters) {
    int end = tokenEnd(text);
    String rest = text.substring(end).trim();
    if (end == 0 || !rest.startsWith("=")) {
      return false;
    }
    String value = rest.substring(1).trim();
    if (value.startsWith("\"")) {
      value = unquote(value);
    } else if (value.isEmpty() || tokenEnd(value) != value.length()) {
      return false;
    }
    return value != null && parameters.putIfAbsent(text.substring(0, end).toLowerCase(Locale.ROOT), value) == null;
  }

  private static int segmentEnd(String field, int start) {
    boolean quoted = false;
    for (int i = start; i < field.length(); i++) {
      char ch = field.charAt(i);
      if (ch == '\\' && quoted) {
        i++;
      } else if (ch == '"') {
        quoted = !quoted;
      } else if (ch == ',' && !quoted) {
        return i;
      }
    }
    return quoted ? -1 : field.length();
  }

  private static int tokenEnd(String text) {
    int end = 0;
    while (end < text.length() && RequestWriter.isTokenCharacter(text.charAt(end))) {
      end++;
    }
    return end;
  }

  private static String unquote(String value) {
    StringBuilder decoded = new StringBuilder();
    for (int i = 1; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch == '"') {
        return i == value.length() - 1 ? decoded.toString() : null;
      }
      if (ch == '\\' && ++i < value.length()) {
        ch = value.charAt(i);
      }
      decoded.append(ch);
    }
    return null;
  }

  private static boolean whitespace(char ch) {
    return ch == ' ' || ch == '\t';
  }
}
