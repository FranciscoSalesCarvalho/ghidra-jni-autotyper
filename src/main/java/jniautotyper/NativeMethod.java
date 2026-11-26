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

/**
 * A Java method declared {@code native}, as far as we know it.
 * Any field except {@link #name} may be unknown (null).
 */
public final class NativeMethod {

	/** Internal class name, e.g. {@code com/foo/Bar}. May be null when unknown. */
	public final String className;
	public final String name;
	/** Method descriptor, e.g. {@code (ILjava/lang/String;)Z}. May be null when unknown. */
	public final String descriptor;
	/** TRUE = static, FALSE = instance, null = unknown. */
	public final Boolean isStatic;
	/** Human readable origin of this information (DEX file, mangled symbol, runtime dump...). */
	public final String origin;

	public NativeMethod(String className, String name, String descriptor, Boolean isStatic,
			String origin) {
		this.className = className;
		this.name = name;
		this.descriptor = descriptor;
		this.isStatic = isStatic;
		this.origin = origin;
	}

	public NativeMethod withClass(String cls, Boolean stat, String newOrigin) {
		return new NativeMethod(cls, name, descriptor, stat != null ? stat : isStatic,
			newOrigin != null ? newOrigin : origin);
	}

	public boolean hasDescriptor() {
		return descriptor != null && JniDescriptor.isValidMethodDescriptor(descriptor);
	}

	public String javaSignature() {
		StringBuilder sb = new StringBuilder();
		if (Boolean.TRUE.equals(isStatic)) {
			sb.append("static ");
		}
		if (hasDescriptor()) {
			sb.append(JniDescriptor.javaName(JniDescriptor.returnType(descriptor))).append(' ');
		}
		sb.append(className != null ? className.replace('/', '.') : "<unknown class>");
		sb.append('.').append(name).append('(');
		if (hasDescriptor() || JniDescriptor.isArgsOnly(descriptor)) {
			boolean first = true;
			for (String p : JniDescriptor.paramTypes(descriptor)) {
				if (!first) {
					sb.append(", ");
				}
				sb.append(JniDescriptor.javaName(p));
				first = false;
			}
		}
		else {
			sb.append("?");
		}
		return sb.append(')').toString();
	}

	@Override
	public String toString() {
		return javaSignature() + " [" + origin + "]";
	}
}
