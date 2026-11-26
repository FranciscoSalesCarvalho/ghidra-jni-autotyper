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
import java.nio.file.Files;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedClassDef;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.dexbacked.DexBackedMethod;

import ghidra.app.util.importer.MessageLog;

/**
 * Index of all {@code native} methods found in one or more DEX files.
 * Uses dexlib2, which ships with Ghidra (FileFormats module), so JADX is not needed.
 */
public final class DexIndex {

	private static final int ACC_STATIC = 0x0008;
	private static final int ACC_NATIVE = 0x0100;
	private static final Pattern DEX_ENTRY = Pattern.compile("(^|.*/)classes\\d*\\.dex$");
	private static final long MAX_ZIP_ENTRY = 512L * 1024 * 1024;

	private final List<NativeMethod> methods = new ArrayList<>();
	private final Map<String, List<NativeMethod>> byShortName = new HashMap<>();
	private final Map<String, NativeMethod> byLongName = new HashMap<>();
	private final Map<String, List<NativeMethod>> byNameAndDesc = new HashMap<>();
	private final Set<String> loadedSources = new LinkedHashSet<>();
	private int dexCount;

	public boolean isEmpty() {
		return methods.isEmpty();
	}

	public int size() {
		return methods.size();
	}

	public int dexCount() {
		return dexCount;
	}

	public Set<String> sources() {
		return loadedSources;
	}

	/** Exact lookup of an exported symbol name (short or long JNI name). */
	public NativeMethod lookupSymbol(String symbol) {
		NativeMethod m = byLongName.get(symbol);
		if (m != null) {
			return m;
		}
		List<NativeMethod> l = byShortName.get(symbol);
		if (l != null && l.size() == 1) {
			return l.get(0);
		}
		return null;
	}

	/** Find candidates by method name + descriptor (used for RegisterNatives tables). */
	public List<NativeMethod> lookupNameAndDesc(String name, String desc) {
		return byNameAndDesc.getOrDefault(name + desc, List.of());
	}

	public NativeMethod lookupExact(String className, String name, String desc) {
		for (NativeMethod m : lookupNameAndDesc(name, desc)) {
			if (m.className.equals(className)) {
				return m;
			}
		}
		return null;
	}

	// ------------------------------------------------------------------ loading

	/** Loads an APK / APKS / XAPK / AAB / JAR / ZIP, a .dex, or a directory. */
	public void load(File f, MessageLog log) {
		try {
			if (f.isDirectory()) {
				loadDirectory(f, 0, log);
			}
			else if (f.getName().toLowerCase().endsWith(".dex")) {
				addDex(Files.readAllBytes(f.toPath()), f.getName(), log);
			}
			else {
				try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
					loadZip(in, f.getName(), 0, log);
				}
			}
			loadedSources.add(f.getAbsolutePath());
		}
		catch (IOException e) {
			log.appendMsg("JNI Auto Typer: could not read " + f + ": " + e.getMessage());
		}
	}

	private void loadDirectory(File dir, int depth, MessageLog log) throws IOException {
		File[] files = dir.listFiles();
		if (files == null) {
			return;
		}
		for (File c : files) {
			if (c.isFile() && DEX_ENTRY.matcher(c.getName()).matches()) {
				addDex(Files.readAllBytes(c.toPath()), dir.getName() + "/" + c.getName(), log);
			}
			else if (c.isDirectory() && depth < 2) {
				loadDirectory(c, depth + 1, log);
			}
		}
	}

	private void loadZip(InputStream raw, String label, int depth, MessageLog log)
			throws IOException {
		ZipInputStream zin = new ZipInputStream(raw);
		ZipEntry e;
		while ((e = zin.getNextEntry()) != null) {
			String n = e.getName();
			if (e.isDirectory()) {
				continue;
			}
			if (DEX_ENTRY.matcher(n).matches()) {
				addDex(readEntry(zin), label + "!" + n, log);
			}
			else if (depth < 2 && n.toLowerCase().endsWith(".apk")) {
				// split APKs (.apks / .xapk): the DEX lives in base.apk
				byte[] nested = readEntry(zin);
				loadZip(new ByteArrayInputStream(nested), label + "!" + n, depth + 1, log);
			}
		}
	}

	private static byte[] readEntry(ZipInputStream zin) throws IOException {
		ByteArrayOutputStream bos = new ByteArrayOutputStream();
		byte[] buf = new byte[1 << 16];
		long total = 0;
		int r;
		while ((r = zin.read(buf)) > 0) {
			total += r;
			if (total > MAX_ZIP_ENTRY) {
				throw new IOException("zip entry too large");
			}
			bos.write(buf, 0, r);
		}
		return bos.toByteArray();
	}

	void addDex(byte[] bytes, String label, MessageLog log) {
		DexBackedDexFile dex = open(bytes);
		if (dex == null) {
			log.appendMsg("JNI Auto Typer: unsupported/invalid DEX skipped: " + label);
			return;
		}
		dexCount++;
		for (DexBackedClassDef cls : dex.getClasses()) {
			String type = cls.getType();
			if (type.length() < 3) {
				continue;
			}
			String className = type.substring(1, type.length() - 1);
			for (DexBackedMethod m : cls.getMethods()) {
				int flags = m.getAccessFlags();
				if ((flags & ACC_NATIVE) == 0) {
					continue;
				}
				StringBuilder d = new StringBuilder("(");
				for (CharSequence p : m.getParameterTypes()) {
					d.append(p);
				}
				d.append(')').append(m.getReturnType());
				add(new NativeMethod(className, m.getName(), d.toString(),
					(flags & ACC_STATIC) != 0, "DEX " + label));
			}
		}
	}

	private static DexBackedDexFile open(byte[] bytes) {
		try {
			return new DexBackedDexFile(Opcodes.getDefault(), bytes);
		}
		catch (Exception first) {
			// dexlib2 bundled with Ghidra may not know the newest DEX version numbers.
			// The id tables we read have not changed, so retry pretending to be v039.
			if (bytes.length > 8 && bytes[0] == 'd' && bytes[1] == 'e' && bytes[2] == 'x') {
				byte[] copy = bytes.clone();
				copy[4] = '0';
				copy[5] = '3';
				copy[6] = '9';
				try {
					return new DexBackedDexFile(Opcodes.getDefault(), copy);
				}
				catch (Exception second) {
					return null;
				}
			}
			return null;
		}
	}

	void add(NativeMethod m) {
		methods.add(m);
		byShortName.computeIfAbsent(JniDescriptor.shortName(m.className, m.name),
			k -> new ArrayList<>()).add(m);
		byLongName.put(JniDescriptor.longName(m.className, m.name, m.descriptor), m);
		byNameAndDesc.computeIfAbsent(m.name + m.descriptor, k -> new ArrayList<>()).add(m);
	}

	/** True if the zip (APK) has an entry whose file name equals {@code soName}. */
	static boolean zipContainsFile(File zip, String soName) {
		try (ZipInputStream zin =
			new ZipInputStream(new BufferedInputStream(new FileInputStream(zip)))) {
			ZipEntry e;
			while ((e = zin.getNextEntry()) != null) {
				String n = e.getName();
				if (n.equals(soName) || n.endsWith("/" + soName)) {
					return true;
				}
				if (n.toLowerCase().endsWith(".apk")) {
					// nested split apk (e.g. split_config.arm64_v8a.apk): look inside.
					// The inner stream only sees the current entry's bytes; it is not
					// closed so the outer stream stays usable.
					ZipInputStream inner = new ZipInputStream(zin);
					ZipEntry ie;
					while ((ie = inner.getNextEntry()) != null) {
						if (ie.getName().endsWith("/" + soName)) {
							return true;
						}
					}
				}
			}
		}
		catch (IOException e) {
			// ignore
		}
		return false;
	}
}
