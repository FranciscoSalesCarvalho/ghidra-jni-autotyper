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

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Helpers for JVM type/method descriptors and JNI name mangling. */
public final class JniDescriptor {

	private static final String FIELD = "\\[*(?:[ZBCSIJFD]|L[^;()\\[\\s]+;)";
	private static final Pattern METHOD_DESC =
		Pattern.compile("\\((?:" + FIELD + ")*\\)(?:V|" + FIELD + ")");
	private static final Pattern JAVA_IDENT = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]{0,255}");

	private JniDescriptor() {
	}

	public static boolean isValidMethodDescriptor(String s) {
		return s != null && s.length() < 4096 && METHOD_DESC.matcher(s).matches();
	}

	public static boolean isJavaIdentifier(String s) {
		return s != null && JAVA_IDENT.matcher(s).matches();
	}

	/** "(I[JLjava/lang/String;)V" -> [I, [J, Ljava/lang/String;] */
	public static List<String> paramTypes(String desc) {
		List<String> out = new ArrayList<>();
		int i = desc.indexOf('(') + 1;
		int end = desc.indexOf(')');
		while (i < end) {
			int start = i;
			while (desc.charAt(i) == '[') {
				i++;
			}
			if (desc.charAt(i) == 'L') {
				i = desc.indexOf(';', i);
			}
			i++;
			out.add(desc.substring(start, i));
		}
		return out;
	}

	public static String returnType(String desc) {
		return desc.substring(desc.indexOf(')') + 1);
	}

	/** Maps a field descriptor to the JNI C type name. */
	public static String jniTypeName(String t) {
		switch (t.charAt(0)) {
			case 'Z': return "jboolean";
			case 'B': return "jbyte";
			case 'C': return "jchar";
			case 'S': return "jshort";
			case 'I': return "jint";
			case 'J': return "jlong";
			case 'F': return "jfloat";
			case 'D': return "jdouble";
			case 'V': return "void";
			case '[':
				if (t.length() == 2) {
					return jniTypeName(t.substring(1)) + "Array";
				}
				return "jobjectArray";
			case 'L':
				switch (t) {
					case "Ljava/lang/String;": return "jstring";
					case "Ljava/lang/Class;": return "jclass";
					case "Ljava/lang/Throwable;": return "jthrowable";
					default: return "jobject";
				}
			default:
				return "jobject";
		}
	}

	/** Pretty Java name: "[Ljava/lang/String;" -> "java.lang.String[]" */
	public static String javaName(String t) {
		int dims = 0;
		while (t.charAt(dims) == '[') {
			dims++;
		}
		String base = t.substring(dims);
		String n;
		switch (base.charAt(0)) {
			case 'Z': n = "boolean"; break;
			case 'B': n = "byte"; break;
			case 'C': n = "char"; break;
			case 'S': n = "short"; break;
			case 'I': n = "int"; break;
			case 'J': n = "long"; break;
			case 'F': n = "float"; break;
			case 'D': n = "double"; break;
			case 'V': n = "void"; break;
			default: n = base.substring(1, base.length() - 1).replace('/', '.');
		}
		return n + "[]".repeat(dims);
	}

	// ---------------------------------------------------------------- mangling

	/** JNI spec name mangling of one component. '/' becomes '_'. */
	public static String mangle(String s) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c == '/' || c == '.') {
				sb.append('_');
			}
			else if (c == '_') {
				sb.append("_1");
			}
			else if (c == ';') {
				sb.append("_2");
			}
			else if (c == '[') {
				sb.append("_3");
			}
			else if (c < 128 && Character.isLetterOrDigit(c)) {
				sb.append(c);
			}
			else {
				sb.append(String.format("_0%04x", (int) c));
			}
		}
		return sb.toString();
	}

	public static String shortName(String className, String method) {
		return "Java_" + mangle(className) + "_" + mangle(method);
	}

	public static String longName(String className, String method, String desc) {
		String args = desc.substring(desc.indexOf('(') + 1, desc.indexOf(')'));
		return shortName(className, method) + "__" + mangle(args);
	}

	/**
	 * Best-effort decode of a {@code Java_...} symbol without any DEX information.
	 * Returns null if the name is not a JNI export.
	 */
	public static NativeMethod decode(String symbol) {
		if (symbol == null || !symbol.startsWith("Java_")) {
			return null;
		}
		String s = symbol.substring(5);
		List<String> comps = new ArrayList<>();
		StringBuilder cur = new StringBuilder();
		String args = null;
		int i = 0;
		while (i < s.length()) {
			char c = s.charAt(i);
			if (c != '_') {
				cur.append(c);
				i++;
				continue;
			}
			char n = i + 1 < s.length() ? s.charAt(i + 1) : 0;
			if (n == '1') {
				cur.append('_');
				i += 2;
			}
			else if (n == '2') {
				cur.append(';');
				i += 2;
			}
			else if (n == '3') {
				cur.append('[');
				i += 2;
			}
			else if (n == '0' && i + 6 <= s.length()) {
				try {
					cur.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16));
				}
				catch (NumberFormatException e) {
					return null;
				}
				i += 6;
			}
			else if (n == '_') {
				comps.add(cur.toString());
				cur.setLength(0);
				args = decodeArgs(s.substring(i + 2));
				i = s.length();
				break;
			}
			else {
				comps.add(cur.toString());
				cur.setLength(0);
				i++;
			}
		}
		if (cur.length() > 0) {
			comps.add(cur.toString());
		}
		if (comps.size() < 2) {
			return null;
		}
		String method = comps.get(comps.size() - 1);
		String cls = String.join("/", comps.subList(0, comps.size() - 1));
		String desc = null;
		if (args != null) {
			// return type is not part of the mangled name; keep it unknown via a marker
			desc = "(" + args + ")";
		}
		return new NativeMethod(cls, method, desc, null, "mangled symbol name");
	}

	private static String decodeArgs(String m) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < m.length(); i++) {
			char c = m.charAt(i);
			if (c != '_') {
				sb.append(c);
				continue;
			}
			char n = i + 1 < m.length() ? m.charAt(i + 1) : 0;
			switch (n) {
				case '1': sb.append('_'); i++; break;
				case '2': sb.append(';'); i++; break;
				case '3': sb.append('['); i++; break;
				case '0':
					if (i + 6 <= m.length()) {
						sb.append((char) Integer.parseInt(m.substring(i + 2, i + 6), 16));
						i += 5;
					}
					break;
				default: sb.append('/');
			}
		}
		return sb.toString();
	}

	/** True if a decoded descriptor has argument types but no return type ("(I)"). */
	public static boolean isArgsOnly(String desc) {
		return desc != null && desc.endsWith(")");
	}
}
