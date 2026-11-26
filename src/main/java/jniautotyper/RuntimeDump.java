/*
 * Copyright 2026 Francisco Sales
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package jniautotyper;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.*;

/**
 * Reads the JSON written by frida/jni_registernatives_dump.js (or anything producing
 * the same shape). Accepts a JSON array or JSON-lines:
 *
 * <pre>
 * {"module":"libfoo.so","class":"com/foo/Bar","name":"baz","sig":"(I)V","offset":"0x1234"}
 * </pre>
 *
 * {@code offset} is relative to the module base (what Ghidra calls the image base for a .so
 * whose first PT_LOAD has vaddr 0).
 */
public final class RuntimeDump {

	public static final class Entry {
		public final String module;
		public final NativeMethod method;
		public final long offset;

		Entry(String module, NativeMethod method, long offset) {
			this.module = module;
			this.method = method;
			this.offset = offset;
		}
	}

	private RuntimeDump() {
	}

	public static List<Entry> read(File f) throws IOException {
		String text = Files.readString(f.toPath(), StandardCharsets.UTF_8).trim();
		List<Entry> out = new ArrayList<>();
		if (text.isEmpty()) {
			return out;
		}
		if (text.startsWith("[")) {
			for (JsonElement e : JsonParser.parseString(text).getAsJsonArray()) {
				parse(e, out);
			}
		}
		else {
			for (String line : text.split("\\R")) {
				line = line.trim();
				if (line.startsWith("{")) {
					parse(JsonParser.parseString(line), out);
				}
			}
		}
		return out;
	}

	private static void parse(JsonElement e, List<Entry> out) {
		if (!e.isJsonObject()) {
			return;
		}
		JsonObject o = e.getAsJsonObject();
		String name = str(o, "name");
		String sig = str(o, "sig");
		JsonElement off = o.get("offset");
		if (name == null || off == null || off.isJsonNull()) {
			return;
		}
		long offset;
		String os = off.getAsString().trim();
		offset = os.startsWith("0x") || os.startsWith("0X") ? Long.parseUnsignedLong(os.substring(2), 16)
				: Long.parseLong(os);
		String cls = str(o, "class");
		if (cls != null) {
			cls = cls.replace('.', '/');
			if (cls.startsWith("L") && cls.endsWith(";")) {
				cls = cls.substring(1, cls.length() - 1);
			}
		}
		Boolean isStatic = o.has("static") && !o.get("static").isJsonNull()
				? o.get("static").getAsBoolean() : null;
		out.add(new Entry(str(o, "module"),
			new NativeMethod(cls, name, sig, isStatic, "runtime RegisterNatives dump"), offset));
	}

	private static String str(JsonObject o, String k) {
		JsonElement e = o.get(k);
		return e == null || e.isJsonNull() ? null : e.getAsString();
	}
}
