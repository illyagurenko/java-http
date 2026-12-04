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

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import io.fusionauth.http.client.internal.stage4.MultipartBody;
import io.fusionauth.http.client.internal.stage4.MultipartBody.Part;
import io.fusionauth.http.client.internal.stage4.RequestBody;

/**
 * Mutable builder for ordered multipart/form-data parts. Files are opened by the client during sending.
 */
public final class MultipartBodyBuilder {
  private final List<Part> parts = new ArrayList<>();

  /**
   * Creates an empty multipart form.
   */
  public MultipartBodyBuilder() {
  }

  /**
   * Appends a UTF-8 text field.
   *
   * @param name  the field name
   * @param value the text to send
   * @return this builder
   * @throws IllegalArgumentException if the name is empty or invalid
   * @throws NullPointerException     if an argument is null
   */
  public MultipartBodyBuilder field(String name, String value) {
    parts.add(new Part(MultipartBody.parameter(name), null, "text/plain; charset=UTF-8",
        RequestBody.bytes(value.getBytes(StandardCharsets.UTF_8))));
    return this;
  }

  /**
   * Appends a file part. The client streams the file and closes its stream after sending.
   *
   * @param fieldName   the field name
   * @param file        the file path whose final component is used as the filename
   * @param contentType the media type to send for the file
   * @return this builder
   * @throws IllegalArgumentException if a name or the content type is invalid
   * @throws NullPointerException     if an argument is null
   */
  public MultipartBodyBuilder file(String fieldName, Path file, String contentType) {
    Path name = file.getFileName();
    if (name == null) {
      throw new IllegalArgumentException("Multipart file must have a filename");
    }
    parts.add(new Part(MultipartBody.parameter(fieldName), MultipartBody.parameter(name.toString()),
        MultipartBody.mediaType(contentType), RequestBody.file(file)));
    return this;
  }

  MultipartBody snapshot() {
    return new MultipartBody(parts);
  }
}
