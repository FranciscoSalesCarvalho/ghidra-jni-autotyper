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

import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds {@code JNINativeMethod[]} tables in data: runs of {name*, signature*, fnPtr} where
 * name is a Java identifier, signature a valid method descriptor and fnPtr points into
 * executable memory. Works for 32/64-bit and both endiannesses, without the decompiler.
 */
public final class NativeTableScanner {

	public static final class Entry {
		public final String name;
		public final String signature;
		public final Address function;
		public final boolean thumb;

		Entry(String name, String signature, Address function, boolean thumb) {
			this.name = name;
			this.signature = signature;
			this.function = function;
			this.thumb = thumb;
		}
	}

	public static final class Table {
		public final Address start;
		public final List<Entry> entries;

		Table(Address start, List<Entry> entries) {
			this.start = start;
			this.entries = entries;
		}
	}

	private final Program program;
	private final Memory mem;
	private final int ptrSize;
	private final AddressSpace space;
	private final boolean armThumbCapable;
	private final Map<Long, String> stringCache = new HashMap<>();

	public NativeTableScanner(Program program) {
		this.program = program;
		this.mem = program.getMemory();
		this.ptrSize = program.getDefaultPointerSize();
		this.space = program.getAddressFactory().getDefaultAddressSpace();
		String proc = program.getLanguage().getProcessor().toString();
		this.armThumbCapable = proc.equals("ARM") && ptrSize == 4;
	}

	public int pointerSize() {
		return ptrSize;
	}

	/** Scan all initialized, non-executable blocks. */
	public List<Table> scanAll(TaskMonitor monitor) throws CancelledException {
		List<Table> out = new ArrayList<>();
		for (MemoryBlock b : mem.getBlocks()) {
			if (!b.isInitialized() || b.isExecute() || b.isExternalBlock() || b.isOverlay()) {
				continue;
			}
			if (b.getSize() < 3L * ptrSize) {
				continue;
			}
			monitor.checkCancelled();
			Address a = b.getStart();
			long misalign = a.getOffset() % ptrSize;
			if (misalign != 0) {
				a = a.add(ptrSize - misalign);
			}
			Address end = b.getEnd();
			while (a.compareTo(end) <= 0 && end.subtract(a) + 1 >= 3L * ptrSize) {
				monitor.checkCancelled();
				Entry e = readEntry(a);
				if (e == null) {
					a = a.add(ptrSize);
					continue;
				}
				Address start = a;
				List<Entry> entries = new ArrayList<>();
				while (e != null) {
					entries.add(e);
					a = a.add(3L * ptrSize);
					if (a.compareTo(end) > 0 || end.subtract(a) + 1 < 3L * ptrSize) {
						break;
					}
					e = readEntry(a);
				}
				out.add(new Table(start, entries));
			}
		}
		return out;
	}

	/** Read a table at a known address (from a RegisterNatives call). count<=0 = until invalid. */
	public Table readTable(Address start, long count) {
		List<Entry> entries = new ArrayList<>();
		Address a = start;
		long max = count > 0 ? Math.min(count, 4096) : 4096;
		for (long i = 0; i < max; i++) {
			Entry e = readEntry(a);
			if (e == null) {
				break;
			}
			entries.add(e);
			try {
				a = a.add(3L * ptrSize);
			}
			catch (AddressOutOfBoundsException ex) {
				break;
			}
		}
		return entries.isEmpty() ? null : new Table(start, entries);
	}

	private Entry readEntry(Address a) {
		try {
			long pName = readPtr(a);
			String name = readCString(pName);
			if (name == null || !JniDescriptor.isJavaIdentifier(name)) {
				return null;
			}
			long pSig = readPtr(a.add(ptrSize));
			String sig = readCString(pSig);
			if (sig == null || !JniDescriptor.isValidMethodDescriptor(sig)) {
				return null;
			}
			long pFn = readPtr(a.add(2L * ptrSize));
			Address fn = codeAddress(pFn);
			if (fn == null) {
				return null;
			}
			return new Entry(name, sig, fn, isThumbPointer(pFn));
		}
		catch (Exception ex) {
			return null;
		}
	}

	long readPtr(Address a) throws MemoryAccessException {
		return ptrSize == 8 ? mem.getLong(a) : (mem.getInt(a) & 0xffffffffL);
	}

	/** Returns the code address for a function pointer, or null. Clears the ARM Thumb bit. */
	public Address codeAddress(long value) {
		long v = value;
		if (armThumbCapable) {
			v &= ~1L;
		}
		Address fn;
		try {
			fn = space.getAddress(v);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
		MemoryBlock b = mem.getBlock(fn);
		if (b == null || !b.isExecute() || !b.isInitialized()) {
			return null;
		}
		return fn;
	}

	public boolean isThumbPointer(long value) {
		return armThumbCapable && (value & 1L) != 0;
	}

	public String readCString(long ptr) {
		if (ptr == 0) {
			return null;
		}
		return stringCache.computeIfAbsent(ptr, this::readCStringUncached);
	}

	public String readCString(Address a) {
		return a == null ? null : readCString(a.getOffset());
	}

	private String readCStringUncached(long ptr) {
		try {
			Address a = space.getAddress(ptr);
			if (!mem.contains(a)) {
				return null;
			}
			byte[] buf = new byte[512];
			int n = 0;
			for (; n < buf.length; n++) {
				byte c = mem.getByte(a.add(n));
				if (c == 0) {
					break;
				}
				if (c < 0x20 || c > 0x7e) {
					return null;
				}
				buf[n] = c;
			}
			if (n == 0 || n == buf.length) {
				return null;
			}
			return new String(buf, 0, n, StandardCharsets.US_ASCII);
		}
		catch (Exception e) {
			return null;
		}
	}

	Program program() {
		return program;
	}
}
