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
package io.fusionauth.http.client.internal.stage4;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipFile;

public final class PublicSuffixes {
  private static final Set<String> Unavailable = Set.of();
  private static final ConcurrentHashMap<String, Set<String>> Rules = new ConcurrentHashMap<>();

  private PublicSuffixes() {
  }

  public static boolean permitsDomain(String domain) {
    int firstDot = domain.indexOf('.');
    if (firstDot < 0) {
      return false;
    }
    String tld = domain.substring(domain.lastIndexOf('.') + 1);
    Set<String> rules = Rules.get(tld);
    if (rules == null) {
      rules = load(tld);
      if (rules != null) {
        Set<String> cached = Rules.putIfAbsent(tld, rules);
        if (cached != null) {
          rules = cached;
        }
      }
    }
    return rules != null && !rules.isEmpty() &&
        (rules.contains("!" + domain) || !(rules.contains(domain) || rules.contains("*." + domain.substring(firstDot + 1))));
  }

  private static Set<String> load(String tld) {
    Path path = Path.of(System.getProperty("java.home"), "lib", "security", "public_suffix_list.dat");
    try (ZipFile file = new ZipFile(path.toFile())) {
      var entry = file.getEntry(tld);
      if (entry == null) {
        entry = file.getEntry(IDN.toUnicode(tld));
      }
      if (entry == null) {
        return null;
      }
      Set<String> rules = new HashSet<>();
      try (var reader = new BufferedReader(new InputStreamReader(file.getInputStream(entry), StandardCharsets.UTF_8))) {
        for (String line; (line = reader.readLine()) != null; ) {
          // The leading byte identifies an ICANN or private rule. Both apply to cookie domains.
          if (line.length() < 2 || (line.charAt(0) != 0 && line.charAt(0) != 1)) {
            return Unavailable;
          }
          String rule = line.substring(1);
          int prefix = rule.startsWith("*.") ? 2 : rule.startsWith("!") ? 1 : 0;
          rules.add(rule.substring(0, prefix) +
              IDN.toASCII(rule.substring(prefix), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT));
        }
      }
      return Set.copyOf(rules);
    } catch (IOException | IllegalArgumentException | SecurityException e) {
      return null;
    }
  }
}
