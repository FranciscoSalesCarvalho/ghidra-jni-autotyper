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

import java.io.File;
import java.util.*;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * JNI Auto Typer: types Android JNI code automatically during auto-analysis.
 *
 * Signature sources, best first:
 *   1. runtime dump of RegisterNatives (Frida JSON)         -> exact, even with encrypted strings
 *   2. DEX read straight from the APK (dexlib2, no JADX)     -> exact Java types, static/instance
 *        APK path: option > container the .so came from > APK/DEX next to the .so on disk
 *   3. JNINativeMethod tables + RegisterNatives calls        -> exact types from the signature string
 *   4. long mangled names (Java_..__args)                    -> argument types, no return type
 *   5. short mangled names only                              -> env + this/class, other params
 *                                                               kept as detected; bookmarked
 */
public class JniAutoTyperAnalyzer extends AbstractAnalyzer {

	public static final String NAME = "JNI Auto Typer";
	private static final String DESCRIPTION =
		"Types Android JNI code: JNIEnv/JavaVM, JNI_OnLoad, Java_* exports, RegisterNatives " +
			"tables and helpers receiving JNIEnv*. Reads Java signatures from the APK's DEX " +
			"directly (no JADX needed) and falls back to name demangling.";

	static final String OPT_APK = "APK / DEX file (optional)";
	static final String OPT_AUTO = "Auto-discover APK";
	static final String OPT_DUMP = "Runtime RegisterNatives dump (JSON, optional)";
	static final String OPT_SCAN = "Scan data for JNINativeMethod tables";
	static final String OPT_DECOMP = "Use decompiler (JNI_OnLoad env, RegisterNatives, helpers)";
	static final String OPT_DEPTH = "JNIEnv propagation depth";
	static final String OPT_RENAME = "Rename RegisterNatives targets";
	static final String OPT_OVERWRITE = "Overwrite user-defined signatures";

	private File apk;
	private boolean auto = true;
	private File dump;
	private boolean scan = true;
	private boolean decomp = true;
	private int depth = 2;
	private boolean rename = true;
	private boolean overwrite = false;

	public JniAutoTyperAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		if (!ElfLoader.ELF_NAME.equals(program.getExecutableFormat())) {
			return false;
		}
		SymbolTable st = program.getSymbolTable();
		if (st.getGlobalSymbols("JNI_OnLoad").size() > 0) {
			return true;
		}
		SymbolIterator it = st.getSymbolIterator("Java_*", true);
		return it.hasNext();
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPT_APK, OptionType.FILE_TYPE, null, null,
			"APK, split-APK bundle (.apks/.xapk), unzipped folder or .dex with the Java side. " +
				"Leave empty to auto-discover.");
		options.registerOption(OPT_AUTO, auto, null,
			"Look for the APK the library was imported from, or APK/DEX files next to it.");
		options.registerOption(OPT_DUMP, OptionType.FILE_TYPE, null, null,
			"JSON from frida/jni_registernatives_dump.js (dynamic registration, packed apps).");
		options.registerOption(OPT_SCAN, scan, null,
			"Find JNINativeMethod {name, signature, fnPtr} arrays in data sections.");
		options.registerOption(OPT_DECOMP, decomp, null,
			"Decompile JNI_OnLoad / JNI functions to type env locals, follow RegisterNatives " +
				"calls (class from FindClass) and type helper functions receiving JNIEnv*.");
		options.registerOption(OPT_DEPTH, depth, null,
			"How many call levels JNIEnv* is propagated into helper functions.");
		options.registerOption(OPT_RENAME, rename, null,
			"Rename functions registered via RegisterNatives to Java_<class>_<method>.");
		options.registerOption(OPT_OVERWRITE, overwrite, null,
			"Also replace signatures you edited by hand (USER_DEFINED).");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		apk = options.getFile(OPT_APK, null);
		auto = options.getBoolean(OPT_AUTO, auto);
		dump = options.getFile(OPT_DUMP, null);
		scan = options.getBoolean(OPT_SCAN, scan);
		decomp = options.getBoolean(OPT_DECOMP, decomp);
		depth = Math.max(0, options.getInt(OPT_DEPTH, depth));
		rename = options.getBoolean(OPT_RENAME, rename);
		overwrite = options.getBoolean(OPT_OVERWRITE, overwrite);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		JniTypes types;
		try {
			types = JniTypes.install(program);
		}
		catch (Exception e) {
			log.appendMsg(NAME + ": could not create JNI types: " + e.getMessage());
			Msg.error(this, NAME + ": could not create JNI types", e);
			return false;
		}

		// --- Java side
		DexIndex dex = new DexIndex();
		List<ApkLocator.Candidate> found = ApkLocator.locate(program, apk, auto);
		for (ApkLocator.Candidate c : found) {
			monitor.checkCancelled();
			monitor.setMessage("JNI: reading DEX from " + c.file.getName());
			dex.load(c.file, log);
		}

		NativeTableScanner scanner = new NativeTableScanner(program);
		JniApplier ap = new JniApplier(program, types, dex, scanner, overwrite, rename, log,
			monitor);
		FunctionManager fm = program.getFunctionManager();
		SymbolTable st = program.getSymbolTable();
		List<Function> roots = new ArrayList<>();

		// --- JNI_OnLoad / JNI_OnUnload
		for (String n : List.of("JNI_OnLoad", "JNI_OnUnload")) {
			for (Symbol s : st.getGlobalSymbols(n)) {
				Function f = ap.ensureFunction(s.getAddress(), false);
				if (f != null) {
					ap.applyOnLoad(f);
					roots.add(f);
				}
			}
		}

		// --- Java_* exports
		monitor.setMessage("JNI: typing Java_* exports");
		List<Symbol> exports = new ArrayList<>();
		for (SymbolIterator it = st.getSymbolIterator("Java_*", true); it.hasNext();) {
			Symbol s = it.next();
			if (!s.isExternal() && s.getAddress().isMemoryAddress() &&
				program.getMemory().getBlock(s.getAddress()) != null &&
				program.getMemory().getBlock(s.getAddress()).isExecute()) {
				exports.add(s);
			}
		}
		for (Symbol s : exports) {
			monitor.checkCancelled();
			Function f = ap.ensureFunction(s.getAddress(), false);
			if (f == null) {
				continue;
			}
			NativeMethod m = dex.lookupSymbol(s.getName());
			if (m != null) {
				if (ap.applyMethod(f, m, SourceType.IMPORTED, null)) {
					ap.statExportsFull++;
				}
				continue;
			}
			NativeMethod decoded = JniDescriptor.decode(s.getName());
			if (decoded == null) {
				continue;
			}
			if (JniDescriptor.isArgsOnly(decoded.descriptor)) {
				if (ap.applyMethod(f, decoded, SourceType.ANALYSIS, null)) {
					ap.statExportsArgsOnly++;
				}
			}
			else if (ap.canTouch(f)) {
				ap.markPartial(f, decoded);
			}
		}

		// --- runtime dump (highest confidence for dynamic registration)
		if (dump != null && dump.isFile()) {
			applyRuntimeDump(program, ap, log);
		}

		// --- static JNINativeMethod tables
		if (scan) {
			monitor.setMessage("JNI: scanning for JNINativeMethod tables");
			for (NativeTableScanner.Table t : scanner.scanAll(monitor)) {
				ap.applyTable(t, null, "JNINativeMethod table @ " + t.start);
			}
		}

		// --- decompiler pass
		if (decomp) {
			for (Address a : ap.typed.keySet()) {
				roots.add(fm.getFunctionAt(a));
			}
			for (Address a : ap.partial) {
				roots.add(fm.getFunctionAt(a));
			}
			new EnvPropagator(ap, depth, monitor).run(roots);
		}

		report(program, dex, found, ap, log);
		return true;
	}

	private void applyRuntimeDump(Program program, JniApplier ap, MessageLog log) {
		List<RuntimeDump.Entry> entries;
		try {
			entries = RuntimeDump.read(dump);
		}
		catch (Exception e) {
			log.appendMsg(NAME + ": could not read runtime dump " + dump + ": " + e.getMessage());
			return;
		}
		Address base = program.getImageBase();
		String me = program.getName();
		for (RuntimeDump.Entry e : entries) {
			if (e.module != null && !e.module.equals(me)) {
				continue;
			}
			long off = e.offset;
			boolean thumb = ap.scanner.isThumbPointer(off);
			if (thumb) {
				off &= ~1L;
			}
			Address a;
			try {
				a = base.add(off);
			}
			catch (Exception ex) {
				continue;
			}
			Function f = ap.ensureFunction(a, thumb);
			if (f == null) {
				continue;
			}
			NativeMethod m = e.method;
			if (m.className != null && m.descriptor != null) {
				NativeMethod exact = ap.dex.lookupExact(m.className, m.name, m.descriptor);
				if (exact != null) {
					m = exact.withClass(exact.className, null, m.origin + " + " + exact.origin);
				}
			}
			String newName = m.className != null ? JniDescriptor.shortName(m.className, m.name)
					: "jni_" + JniDescriptor.mangle(m.name);
			if (ap.applyMethod(f, m, SourceType.IMPORTED, newName)) {
				ap.statRuntime++;
			}
		}
	}

	private void report(Program program, DexIndex dex, List<ApkLocator.Candidate> found,
			JniApplier ap, MessageLog log) {
		StringBuilder sb = new StringBuilder();
		sb.append(NAME).append(" on ").append(program.getName()).append('\n');
		if (found.isEmpty()) {
			sb.append("  Java side: NOT FOUND (no APK option, not imported from an APK, no " +
				"APK/DEX next to the .so) -> using symbol names and in-binary signatures only\n");
		}
		else {
			for (ApkLocator.Candidate c : found) {
				sb.append("  Java side: ").append(c).append('\n');
			}
			sb.append("  DEX files: ").append(dex.dexCount()).append(", native methods: ")
					.append(dex.size()).append('\n');
		}
		sb.append("  Java_* functions fully typed from DEX: ").append(ap.statExportsFull).append('\n');
		sb.append("  Java_* exports typed from long mangled name: ").append(ap.statExportsArgsOnly)
				.append('\n');
		sb.append("  Java_* exports only env/this typed (bookmarked): ")
				.append(ap.statExportsPartial).append(" of ").append(ap.partial.size()).append('\n');
		sb.append("  JNINativeMethod tables: ").append(ap.statTables)
				.append(", RegisterNatives calls followed: ").append(ap.statRegisterCalls)
				.append(", registered functions typed: ").append(ap.statRegistered).append('\n');
		sb.append("  Runtime dump entries applied: ").append(ap.statRuntime).append('\n');
		sb.append("  JNIEnv locals typed: ").append(ap.statEnvVars)
				.append(", helper params typed: ").append(ap.statEnvParams);
		log.appendMsg(sb.toString());
		Msg.info(this, sb.toString());
	}
}
