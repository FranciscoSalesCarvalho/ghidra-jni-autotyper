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
import java.util.regex.Pattern;

import ghidra.formats.gfilesystem.FSRL;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

/**
 * Finds where the Java side (DEX) of a native library lives, without asking the user.
 *
 * Order:
 *  1. explicit path from the analyzer options
 *  2. the container the .so was imported from (Ghidra FSRL, e.g. app.apk|zip://lib/arm64-v8a/libx.so)
 *  3. APK / split APKs / unzipped DEX next to the .so on disk (walking up a few folders)
 */
public final class ApkLocator {

	private static final Pattern DEX_FILE = Pattern.compile("classes\\d*\\.dex");
	private static final int MAX_LEVELS = 5;
	private static final int MAX_ARCHIVES = 8;

	public static final class Candidate {
		public final File file;
		public final String how;

		Candidate(File file, String how) {
			this.file = file;
			this.how = how;
		}

		@Override
		public String toString() {
			return file + " (" + how + ")";
		}
	}

	private ApkLocator() {
	}

	public static List<Candidate> locate(Program program, File explicit, boolean auto) {
		LinkedHashMap<String, Candidate> out = new LinkedHashMap<>();
		if (explicit != null && explicit.getPath().length() > 0) {
			if (explicit.exists()) {
				put(out, explicit, "analyzer option");
			}
		}
		if (!auto || !out.isEmpty()) {
			return new ArrayList<>(out.values());
		}

		String soName = program.getName();
		List<File> origins = new ArrayList<>();

		// 2. Imported from inside a container?
		File container = fromFsrl(program, origins);
		if (container != null && isArchive(container)) {
			put(out, container, "container the library was imported from");
			return new ArrayList<>(out.values());
		}

		// 3. Executable path recorded at import time
		File exe = toFile(program.getExecutablePath());
		if (exe != null) {
			origins.add(exe);
		}

		for (File origin : origins) {
			File dir = origin.isDirectory() ? origin : origin.getParentFile();
			for (int level = 0; dir != null && level < MAX_LEVELS; level++, dir = dir.getParentFile()) {
				List<Candidate> found = scanDir(dir, soName);
				if (!found.isEmpty()) {
					for (Candidate c : found) {
						out.putIfAbsent(c.file.getAbsolutePath(), c);
					}
					return new ArrayList<>(out.values());
				}
			}
		}
		return new ArrayList<>(out.values());
	}

	private static List<Candidate> scanDir(File dir, String soName) {
		List<Candidate> result = new ArrayList<>();
		File[] files = dir.listFiles();
		if (files == null) {
			return result;
		}
		boolean hasDex = false;
		List<File> archives = new ArrayList<>();
		for (File f : files) {
			if (!f.isFile()) {
				continue;
			}
			if (DEX_FILE.matcher(f.getName()).matches()) {
				hasDex = true;
			}
			else if (isArchive(f)) {
				archives.add(f);
			}
		}
		if (hasDex) {
			// unzipped APK (e.g. "unzip app.apk -d out/" or apktool --no-src)
			result.add(new Candidate(dir, "folder with classes*.dex near the library"));
		}
		if (!archives.isEmpty() && archives.size() <= MAX_ARCHIVES * 4) {
			List<File> matching = new ArrayList<>();
			for (File a : archives) {
				if (DexIndex.zipContainsFile(a, soName)) {
					matching.add(a);
				}
			}
			List<File> chosen = !matching.isEmpty() ? matching : archives;
			String how = !matching.isEmpty() ? "APK next to the library that contains " + soName
					: "APK next to the library";
			for (File a : chosen.subList(0, Math.min(chosen.size(), MAX_ARCHIVES))) {
				result.add(new Candidate(a, how));
			}
		}
		return result;
	}

	private static File fromFsrl(Program program, List<File> origins) {
		try {
			Options info = program.getOptions(Program.PROGRAM_INFO);
			String s = info.getString("FSRL", null);
			if (s == null) {
				return null;
			}
			List<FSRL> parts = FSRL.fromString(s).split();
			File root = toFile(parts.get(0).getPath());
			if (root == null) {
				return null;
			}
			origins.add(root);
			return parts.size() > 1 ? root : null;
		}
		catch (Exception e) {
			return null;
		}
	}

	static boolean isArchive(File f) {
		String n = f.getName().toLowerCase();
		return n.endsWith(".apk") || n.endsWith(".apks") || n.endsWith(".xapk") ||
			n.endsWith(".apkm") || n.endsWith(".aab");
	}

	private static File toFile(String path) {
		if (path == null || path.isEmpty()) {
			return null;
		}
		// Ghidra stores Windows paths as "/C:/..."
		if (path.length() > 3 && path.charAt(0) == '/' && path.charAt(2) == ':') {
			path = path.substring(1);
		}
		File f = new File(path);
		return f.exists() ? f : null;
	}

	private static void put(Map<String, Candidate> m, File f, String how) {
		m.putIfAbsent(f.getAbsolutePath(), new Candidate(f, how));
	}
}
