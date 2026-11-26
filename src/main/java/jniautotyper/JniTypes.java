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

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.cparser.C.CParser;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;

/**
 * Creates the JNI data types inside the program (category /JNI) from the header embedded
 * in the extension, so nothing has to be loaded by hand in the Data Type Manager.
 */
public final class JniTypes {

	public static final CategoryPath CATEGORY = new CategoryPath("/JNI");
	public static final String ENV_STRUCT = "JNINativeInterface_";
	public static final String VM_STRUCT = "JNIInvokeInterface_";

	private final DataTypeManager dtm;
	private final Map<String, DataType> cache = new HashMap<>();

	private JniTypes(DataTypeManager dtm) {
		this.dtm = dtm;
	}

	public static JniTypes install(Program program) throws Exception {
		DataTypeManager dtm = program.getDataTypeManager();
		JniTypes t = new JniTypes(dtm);
		if (t.find("JNIEnv") == null || t.find(ENV_STRUCT) == null) {
			String header = readHeader();
			Category root = dtm.getRootCategory();
			Set<String> before = new HashSet<>();
			for (DataType d : root.getDataTypes()) {
				before.add(d.getName());
			}
			CParser parser = new CParser(dtm, true, null);
			parser.setParseFileName("JNI");
			parser.parse(header);
			// CParser stores into the root category; keep the program tidy under /JNI
			Category jni = dtm.createCategory(CATEGORY);
			for (DataType d : root.getDataTypes()) {
				if (before.contains(d.getName()) || d instanceof Pointer || d instanceof Array) {
					continue;
				}
				try {
					jni.moveDataType(d, DataTypeConflictHandler.DEFAULT_HANDLER);
				}
				catch (Exception e) {
					// leave it in root; lookups below search everywhere
				}
			}
			t.cache.clear();
		}
		for (String required : List.of("JNIEnv", "JavaVM", "jobject", "jclass", "jint",
			"JNINativeMethod", ENV_STRUCT, VM_STRUCT)) {
			if (t.get(required) == null) {
				throw new IllegalStateException("JNI type missing after parse: " + required);
			}
		}
		return t;
	}

	private static String readHeader() throws IOException {
		try (InputStream in = JniTypes.class.getResourceAsStream("jni_android.h")) {
			if (in == null) {
				throw new IOException("embedded jni_android.h not found");
			}
			return new String(in.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

	private DataType find(String name) {
		DataType dt = dtm.getDataType(CATEGORY, name);
		if (dt != null) {
			return dt;
		}
		dt = dtm.getDataType(CategoryPath.ROOT, name);
		if (dt != null && !(dt instanceof Pointer)) {
			return dt;
		}
		// CParser may place types under a category named after the parse file
		List<DataType> found = new ArrayList<>();
		dtm.findDataTypes(name, found);
		for (DataType d : found) {
			if (d.getCategoryPath().getPath().toUpperCase().contains("JNI")) {
				return d;
			}
		}
		return null;
	}

	public DataType get(String name) {
		if ("void".equals(name)) {
			return VoidDataType.dataType;
		}
		return cache.computeIfAbsent(name, this::find);
	}

	public DataType ptr(DataType dt) {
		return dtm.getPointer(dt);
	}

	public DataType envPtr() {
		return ptr(get("JNIEnv"));
	}

	public DataType vmPtr() {
		return ptr(get("JavaVM"));
	}

	/** JNI C type for a JVM field descriptor ("I", "Ljava/lang/String;", "[B"...). */
	public DataType forDescriptor(String fieldDesc) {
		DataType dt = get(JniDescriptor.jniTypeName(fieldDesc));
		return dt != null ? dt : get("jobject");
	}

	public Structure envStruct() {
		return (Structure) get(ENV_STRUCT);
	}

	public Structure vmStruct() {
		return (Structure) get(VM_STRUCT);
	}

	// ------------------------------------------------------------- type tests

	/**
	 * Strips typedefs and pointers; returns the name of the structure found and the number
	 * of pointer levels crossed (JNIEnv* -> 2 levels -> JNINativeInterface_).
	 */
	public static String interfaceBehind(DataType dt, int[] levelsOut) {
		int levels = 0;
		for (int guard = 0; dt != null && guard < 8; guard++) {
			if (dt instanceof TypeDef td) {
				dt = td.getDataType();
			}
			else if (dt instanceof Pointer p) {
				levels++;
				dt = p.getDataType();
			}
			else {
				break;
			}
		}
		if (levelsOut != null) {
			levelsOut[0] = levels;
		}
		if (dt instanceof Structure s) {
			String n = s.getName();
			if (n.equals(ENV_STRUCT) || n.equals(VM_STRUCT)) {
				return n;
			}
		}
		return null;
	}

	public static boolean isEnvPtr(DataType dt) {
		int[] l = new int[1];
		return ENV_STRUCT.equals(interfaceBehind(dt, l)) && l[0] == 2;
	}

	/** C++ flavour from jni.h / DWARF: _JNIEnv* (struct _JNIEnv { functions; ... }). */
	public static boolean isCppEnvPtr(DataType dt) {
		while (dt instanceof TypeDef td) {
			dt = td.getDataType();
		}
		if (!(dt instanceof Pointer p)) {
			return false;
		}
		DataType t = p.getDataType();
		while (t instanceof TypeDef td) {
			if (isCppEnvName(td.getName())) {
				return true;
			}
			t = td.getDataType();
		}
		return t != null && isCppEnvName(t.getName());
	}

	/** Android NDK jni.h uses _JNIEnv, OpenJDK's uses JNIEnv_. */
	private static boolean isCppEnvName(String n) {
		return n.equals("_JNIEnv") || n.equals("JNIEnv_");
	}

	public static boolean isVmPtr(DataType dt) {
		int[] l = new int[1];
		return VM_STRUCT.equals(interfaceBehind(dt, l)) && l[0] == 2;
	}
}
