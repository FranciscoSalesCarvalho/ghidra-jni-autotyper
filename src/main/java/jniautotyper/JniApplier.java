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

import java.math.BigInteger;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;

/** Applies JNI knowledge (signatures, names, comments, table types) to the program. */
public final class JniApplier {

	static final String BOOKMARK_CATEGORY = "JNI Auto Typer";
	private static final String COMMENT_TAG = "JNI: ";

	final Program program;
	final JniTypes types;
	final DexIndex dex;
	final MessageLog log;
	final TaskMonitor monitor;
	final NativeTableScanner scanner;
	final boolean overwriteUser;
	final boolean renameRegistered;

	/** Functions with a complete Java-derived signature. */
	final Map<Address, NativeMethod> typed = new LinkedHashMap<>();
	/** Functions where we only know env + this/class; finished by the decompiler pass. */
	final Set<Address> partial = new LinkedHashSet<>();
	final Set<Address> tablesApplied = new HashSet<>();

	int statExportsFull, statExportsArgsOnly, statExportsPartial, statRegistered, statTables,
			statRuntime, statEnvVars, statEnvParams, statRegisterCalls;

	JniApplier(Program program, JniTypes types, DexIndex dex, NativeTableScanner scanner,
			boolean overwriteUser, boolean renameRegistered, MessageLog log, TaskMonitor monitor) {
		this.program = program;
		this.types = types;
		this.dex = dex;
		this.scanner = scanner;
		this.overwriteUser = overwriteUser;
		this.renameRegistered = renameRegistered;
		this.log = log;
		this.monitor = monitor;
	}

	// ------------------------------------------------------------ functions

	Function ensureFunction(Address a, boolean thumb) {
		Listing listing = program.getListing();
		Function f = listing.getFunctionAt(a);
		if (f != null) {
			return f;
		}
		if (listing.getInstructionAt(a) == null) {
			if (thumb) {
				Register tmode = program.getRegister("TMode");
				if (tmode != null) {
					try {
						program.getProgramContext().setValue(tmode, a, a, BigInteger.ONE);
					}
					catch (Exception e) {
						// ignore
					}
				}
			}
			new DisassembleCommand(a, null, true).applyTo(program, monitor);
		}
		CreateFunctionCmd cmd = new CreateFunctionCmd(a);
		cmd.applyTo(program, monitor);
		return listing.getFunctionAt(a);
	}

	boolean canTouch(Function f) {
		return f != null && !f.isExternal() &&
			(overwriteUser || f.getSignatureSource() != SourceType.USER_DEFINED);
	}

	/**
	 * Applies a signature from a NativeMethod. Descriptor may be complete, args-only "(I)"
	 * (from a long mangled name) or absent (then only a partial apply is done).
	 */
	boolean applyMethod(Function f, NativeMethod m, SourceType src, String newName) {
		if (!canTouch(f)) {
			return false;
		}
		String desc = m.descriptor;
		boolean full = m.hasDescriptor();
		boolean argsOnly = !full && JniDescriptor.isArgsOnly(desc);
		if (!full && !argsOnly) {
			markPartial(f, m);
			return false;
		}

		List<ParameterDefinition> params = new ArrayList<>();
		params.add(new ParameterDefinitionImpl("env", types.envPtr(), "JNIEnv*"));
		params.add(secondParam(m.isStatic));
		int i = 1;
		for (String t : JniDescriptor.paramTypes(desc)) {
			params.add(new ParameterDefinitionImpl("p" + i++, types.forDescriptor(t),
				JniDescriptor.javaName(t)));
		}
		FunctionDefinitionDataType def =
			new FunctionDefinitionDataType(f.getName(), program.getDataTypeManager());
		def.setArguments(params.toArray(ParameterDefinition[]::new));
		if (full) {
			def.setReturnType(types.forDescriptor(JniDescriptor.returnType(desc)));
		}
		else {
			def.setReturnType(f.getReturnType());
		}
		ApplyFunctionSignatureCmd cmd = signatureCmd(f, def, src);
		if (!cmd.applyTo(program, monitor)) {
			log.appendMsg("JNI Auto Typer: could not apply signature at " + f.getEntryPoint() +
				": " + cmd.getStatusMsg());
			return false;
		}
		rename(f, newName);
		setComment(f, m.javaSignature() + "  [" + m.origin + "]" +
			(argsOnly ? "  (return type unknown)" : ""));
		partial.remove(f.getEntryPoint());
		if (full) {
			typed.put(f.getEntryPoint(), m);
		}
		else {
			partial.remove(f.getEntryPoint());
			typed.putIfAbsent(f.getEntryPoint(), m);
		}
		return true;
	}

	private static ApplyFunctionSignatureCmd signatureCmd(Function f, FunctionDefinitionDataType def,
			SourceType src) {
		return new ApplyFunctionSignatureCmd(f.getEntryPoint(), def, src, true, false,
			DataTypeConflictHandler.DEFAULT_HANDLER, FunctionRenameOption.NO_CHANGE);
	}

	private ParameterDefinition secondParam(Boolean isStatic) {
		if (Boolean.TRUE.equals(isStatic)) {
			return new ParameterDefinitionImpl("clazz", types.get("jclass"), "static method");
		}
		if (Boolean.FALSE.equals(isStatic)) {
			return new ParameterDefinitionImpl("thiz", types.get("jobject"), "instance method");
		}
		return new ParameterDefinitionImpl("thizOrClazz", types.get("jobject"),
			"static/instance unknown");
	}

	void markPartial(Function f, NativeMethod m) {
		partial.add(f.getEntryPoint());
		setComment(f, m.javaSignature() + "  [" + m.origin +
			"]  Java signature NOT resolved: set 'APK / DEX file' in Analysis Options > " +
			JniAutoTyperAnalyzer.NAME + " and run it again (Analysis > One Shot).");
		program.getBookmarkManager().setBookmark(f.getEntryPoint(), BookmarkType.WARNING,
			BOOKMARK_CATEGORY, "JNI signature unresolved (no DEX): " + f.getName());
	}

	void rename(Function f, String newName) {
		if (newName == null || newName.equals(f.getName())) {
			return;
		}
		Symbol s = f.getSymbol();
		SourceType cur = s.getSource();
		boolean isDefault = cur == SourceType.DEFAULT;
		boolean ours = cur == SourceType.ANALYSIS && f.getName().startsWith("jni_");
		if (!renameRegistered || !(isDefault || ours)) {
			// keep real names (symbols, demangled C++, user edits); add ours as a label
			addLabel(f.getEntryPoint(), newName);
			return;
		}
		try {
			f.setName(newName, SourceType.ANALYSIS);
		}
		catch (Exception e) {
			addLabel(f.getEntryPoint(), newName);
		}
	}

	private void addLabel(Address a, String name) {
		try {
			SymbolTable st = program.getSymbolTable();
			if (st.getGlobalSymbol(name, a) == null) {
				st.createLabel(a, name, SourceType.ANALYSIS);
			}
		}
		catch (Exception e) {
			// ignore
		}
	}

	void setComment(Function f, String text) {
		String existing = f.getComment();
		StringBuilder sb = new StringBuilder();
		if (existing != null) {
			for (String line : existing.split("\n")) {
				if (!line.startsWith(COMMENT_TAG)) {
					sb.append(line).append('\n');
				}
			}
		}
		sb.append(COMMENT_TAG).append(text);
		f.setComment(sb.toString());
	}

	// ------------------------------------------------------------ JNI_OnLoad

	void applyOnLoad(Function f) {
		if (!canTouch(f)) {
			return;
		}
		FunctionDefinitionDataType def =
			new FunctionDefinitionDataType(f.getName(), program.getDataTypeManager());
		def.setArguments(new ParameterDefinitionImpl("vm", types.vmPtr(), null),
			new ParameterDefinitionImpl("reserved", PointerDataType.dataType, null));
		def.setReturnType(f.getName().equals("JNI_OnLoad") ? types.get("jint")
				: VoidDataType.dataType);
		signatureCmd(f, def, SourceType.IMPORTED).applyTo(program, monitor);
	}

	// ------------------------------------------------------------ tables

	/**
	 * Applies a JNINativeMethod[] table. className may be null (unknown).
	 * Returns number of functions typed.
	 */
	int applyTable(NativeTableScanner.Table t, String className, String how) {
		if (t == null) {
			return 0;
		}
		boolean firstTime = tablesApplied.add(t.start);
		if (firstTime) {
			statTables++;
			createTableData(t);
		}
		if (className != null) {
			addLabel(t.start, "jniMethods_" + JniDescriptor.mangle(className));
		}
		Map<String, Integer> nameCount = new HashMap<>();
		for (NativeTableScanner.Entry e : t.entries) {
			nameCount.merge(e.name, 1, Integer::sum);
		}
		int n = 0;
		for (NativeTableScanner.Entry e : t.entries) {
			NativeMethod m = resolveRegistered(className, e.name, e.signature, how);
			NativeMethod prev = typed.get(e.function);
			if (prev != null && (prev.className != null || m.className == null)) {
				continue; // nothing new
			}
			Function f = ensureFunction(e.function, e.thumb);
			if (f == null) {
				continue;
			}
			String newName;
			if (m.className != null) {
				boolean overloaded = nameCount.get(e.name) > 1;
				newName = overloaded ? JniDescriptor.longName(m.className, m.name, m.descriptor)
						: JniDescriptor.shortName(m.className, m.name);
			}
			else {
				newName = "jni_" + JniDescriptor.mangle(e.name);
			}
			if (applyMethod(f, m, SourceType.IMPORTED, newName)) {
				n++;
				if (prev == null) {
					statRegistered++;
				}
			}
		}
		return n;
	}

	private NativeMethod resolveRegistered(String className, String name, String sig,
			String how) {
		if (className != null) {
			NativeMethod exact = dex.lookupExact(className, name, sig);
			if (exact != null) {
				return exact.withClass(className, null, how + " + " + exact.origin);
			}
			return new NativeMethod(className, name, sig, null, how);
		}
		List<NativeMethod> c = dex.lookupNameAndDesc(name, sig);
		if (c.size() == 1) {
			NativeMethod m = c.get(0);
			return m.withClass(m.className, null, how + " + class from " + m.origin);
		}
		return new NativeMethod(null, name, sig, null, how);
	}

	private void createTableData(NativeTableScanner.Table t) {
		DataType elem = types.get("JNINativeMethod");
		if (elem == null) {
			return;
		}
		ArrayDataType arr = new ArrayDataType(elem, t.entries.size(), elem.getLength());
		try {
			DataUtilities.createData(program, t.start, arr, -1,
				DataUtilities.ClearDataMode.CLEAR_ALL_DEFAULT_CONFLICT_DATA);
		}
		catch (Exception e) {
			try {
				DataUtilities.createData(program, t.start, arr, -1,
					DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
			}
			catch (Exception e2) {
				log.appendMsg("JNI Auto Typer: could not create JNINativeMethod[" +
					t.entries.size() + "] at " + t.start + ": " + e2.getMessage());
			}
		}
	}
}
