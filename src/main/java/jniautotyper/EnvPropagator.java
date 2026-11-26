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

import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Decompiler pass:
 *  - JNI_OnLoad: vm->GetEnv(&env) / AttachCurrentThread(&env) -> local "env" typed JNIEnv*
 *  - env->RegisterNatives(clazz, table, n) -> table typed, class resolved from FindClass("...")
 *  - JNIEnv* passed to helper functions -> callee parameter typed JNIEnv* (bounded depth)
 *  - finishes "partial" functions (signature unknown): keeps detected params, types env/this
 */
final class EnvPropagator {

	private static final int TIMEOUT_SECS = 60;

	private final JniApplier ap;
	private final Program program;
	private final int maxDepth;
	private final TaskMonitor monitor;
	private final Register sp;
	private final AddressSpace space;
	private DecompInterface ifc;

	EnvPropagator(JniApplier ap, int maxDepth, TaskMonitor monitor) {
		this.ap = ap;
		this.program = ap.program;
		this.maxDepth = maxDepth;
		this.monitor = monitor;
		this.sp = program.getCompilerSpec().getStackPointer();
		this.space = program.getAddressFactory().getDefaultAddressSpace();
	}

	void run(Collection<Function> roots) throws CancelledException {
		ifc = new DecompInterface();
		try {
			ifc.setOptions(new DecompileOptions());
			ifc.toggleSyntaxTree(true);
			ifc.setSimplificationStyle("decompile");
			if (!ifc.openProgram(program)) {
				ap.log.appendMsg("JNI Auto Typer: decompiler unavailable: " + ifc.getLastMessage());
				return;
			}
			Deque<Object[]> work = new ArrayDeque<>();
			Set<Address> seen = new HashSet<>();
			for (Function f : roots) {
				if (f != null && seen.add(f.getEntryPoint())) {
					work.add(new Object[] { f, 0 });
				}
			}
			monitor.initialize(work.size());
			while (!work.isEmpty()) {
				monitor.checkCancelled();
				Object[] item = work.poll();
				Function f = (Function) item[0];
				int depth = (Integer) item[1];
				monitor.setMessage("JNI: decompiling " + f.getName());
				for (Function callee : process(f)) {
					if (depth < maxDepth && seen.add(callee.getEntryPoint())) {
						work.add(new Object[] { callee, depth + 1 });
					}
				}
				monitor.incrementProgress(1);
			}
		}
		finally {
			ifc.dispose();
		}
	}

	private HighFunction decompile(Function f) {
		DecompileResults r = ifc.decompileFunction(f, TIMEOUT_SECS, monitor);
		return r != null && r.decompileCompleted() ? r.getHighFunction() : null;
	}

	/** Returns callees that received a JNIEnv* parameter. */
	private List<Function> process(Function f) {
		List<Function> callees = new ArrayList<>();
		if (f.isExternal() || f.isThunk()) {
			return callees;
		}
		HighFunction hf = decompile(f);
		if (hf == null) {
			return callees;
		}

		if (ap.partial.contains(f.getEntryPoint()) && ap.canTouch(f)) {
			if (finishPartial(f, hf)) {
				hf = decompile(f);
				if (hf == null) {
					return callees;
				}
			}
		}

		// 1. GetEnv / AttachCurrentThread out-params -> local env
		boolean changed = false;
		for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext();) {
			PcodeOpAST op = it.next();
			Call c = classify(op);
			// C++ wrapper calls (JavaVM_::GetEnv) already carry a typed out-param
			if (c != null && c.vm && op.getOpcode() == PcodeOp.CALLIND &&
				(c.member.equals("GetEnv") || c.member.startsWith("AttachCurrentThread")) &&
				op.getNumInputs() > 2) {
				changed |= typeLocalEnv(f, op.getInput(2));
			}
		}
		if (changed) {
			hf = decompile(f);
			if (hf == null) {
				return callees;
			}
		}

		// 2. RegisterNatives + env passed to callees
		DataType envPtr = ap.types.envPtr();
		for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext();) {
			PcodeOpAST op = it.next();
			Call jc = classify(op);
			if (jc != null) {
				if (!jc.vm && jc.member.equals("RegisterNatives") && op.getNumInputs() >= 5) {
					handleRegisterNatives(f, op);
				}
			}
			else if (op.getOpcode() == PcodeOp.CALL) {
				Function callee = program.getFunctionManager()
						.getFunctionAt(op.getInput(0).getAddress());
				if (callee == null || callee.isExternal() || callee.isThunk() ||
					ap.typed.containsKey(callee.getEntryPoint())) {
					continue;
				}
				for (int i = 1; i < op.getNumInputs(); i++) {
					HighVariable hv = op.getInput(i).getHigh();
					if (hv != null && (JniTypes.isEnvPtr(hv.getDataType()) ||
						JniTypes.isCppEnvPtr(hv.getDataType()))) {
						if (typeCalleeParam(callee, i - 1, envPtr)) {
							callees.add(callee);
						}
						break;
					}
				}
			}
		}
		return callees;
	}

	// ---------------------------------------------------------------- partial

	private boolean finishPartial(Function f, HighFunction hf) {
		try {
			HighFunctionDBUtil.commitParamsToDatabase(hf, true,
				HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
			if (f.getParameterCount() < 2) {
				// every JNI function has (env, this/class); make sure both exist
				List<Variable> params = new ArrayList<>(Arrays.asList(f.getParameters()));
				if (params.isEmpty()) {
					params.add(new ParameterImpl("env", ap.types.envPtr(), program));
				}
				params.add(new ParameterImpl("thizOrClazz", ap.types.get("jobject"), program));
				f.updateFunction(null, null, params,
					Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
					SourceType.ANALYSIS);
			}
			Parameter[] ps = f.getParameters();
			if (ps.length > 0) {
				ps[0].setDataType(ap.types.envPtr(), SourceType.ANALYSIS);
				ps[0].setName("env", SourceType.ANALYSIS);
			}
			if (ps.length > 1) {
				ps[1].setDataType(ap.types.get("jobject"), SourceType.ANALYSIS);
				ps[1].setName("thizOrClazz", SourceType.ANALYSIS);
			}
			ap.statExportsPartial++;
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	// ---------------------------------------------------------------- env typing

	private boolean typeLocalEnv(Function f, Varnode outArg) {
		Long off = stackOffset(outArg);
		if (off == null) {
			return false;
		}
		try {
			StackFrame frame = f.getStackFrame();
			Variable v = frame.getVariableContaining(off.intValue());
			DataType envPtr = ap.types.envPtr();
			if (v != null) {
				if (v.getStackOffset() != off || (!ap.overwriteUser &&
					v.getSource() == SourceType.USER_DEFINED)) {
					return false;
				}
				if (JniTypes.isEnvPtr(v.getDataType()) || JniTypes.isCppEnvPtr(v.getDataType())) {
					return false;
				}
				v.setDataType(envPtr, true, true, SourceType.ANALYSIS);
				try {
					v.setName("env", SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// name clash, keep type
				}
			}
			else {
				frame.createVariable("env", off.intValue(), envPtr, SourceType.ANALYSIS);
			}
			ap.statEnvVars++;
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	private boolean typeCalleeParam(Function callee, int index, DataType envPtr) {
		if (!ap.canTouch(callee)) {
			return false;
		}
		try {
			if (callee.getParameterCount() <= index) {
				HighFunction hf = decompile(callee);
				if (hf == null) {
					return false;
				}
				HighFunctionDBUtil.commitParamsToDatabase(hf, true,
					HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
			}
			if (callee.getParameterCount() <= index) {
				return false;
			}
			Parameter p = callee.getParameter(index);
			if (JniTypes.isEnvPtr(p.getDataType()) || JniTypes.isCppEnvPtr(p.getDataType())) {
				return true;
			}
			p.setDataType(envPtr, SourceType.ANALYSIS);
			if (p.getSource() != SourceType.USER_DEFINED) {
				try {
					p.setName("env", SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// ignore
				}
			}
			ap.statEnvParams++;
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	// ---------------------------------------------------------------- RegisterNatives

	private void handleRegisterNatives(Function f, PcodeOp op) {
		Address table = constAddress(op.getInput(3));
		if (table == null) {
			return;
		}
		Long count = constValue(op.getInput(4));
		String cls = className(op.getInput(2), 0);
		NativeTableScanner.Table t = ap.scanner.readTable(table, count == null ? -1 : count);
		if (t == null) {
			ap.log.appendMsg("JNI Auto Typer: RegisterNatives in " + f.getName() + " uses table " +
				table + " but its strings are not readable statically (encrypted?). " +
				"Use the Frida dump (frida/jni_registernatives_dump.js).");
			return;
		}
		ap.statRegisterCalls++;
		String caller = f.getName();
		ap.applyTable(t, cls, "RegisterNatives in " + caller);
		if (f.getSymbol().getSource() == SourceType.DEFAULT) {
			try {
				f.setName(cls != null ? "jniRegisterNatives_" + JniDescriptor.mangle(cls)
						: "jniRegisterNatives_" + f.getEntryPoint(), SourceType.ANALYSIS);
			}
			catch (Exception e) {
				// keep default name
			}
		}
	}

	private String className(Varnode v, int depth) {
		if (v == null || depth > 6) {
			return null;
		}
		PcodeOp d = v.getDef();
		if (d == null) {
			return null;
		}
		switch (d.getOpcode()) {
			case PcodeOp.CAST:
			case PcodeOp.COPY:
			case PcodeOp.INDIRECT:
				return className(d.getInput(0), depth + 1);
			case PcodeOp.MULTIEQUAL:
				for (int i = 0; i < d.getNumInputs(); i++) {
					String s = className(d.getInput(i), depth + 1);
					if (s != null) {
						return s;
					}
				}
				return null;
			case PcodeOp.CALL:
			case PcodeOp.CALLIND:
				Call c = classify(d);
				if (c == null || c.vm) {
					return null;
				}
				if (c.member.equals("FindClass") && d.getNumInputs() > 2) {
					String s = ap.scanner.readCString(constAddress(d.getInput(2)));
					return s == null ? null : s.replace('.', '/');
				}
				if (c.member.startsWith("New") && c.member.endsWith("Ref") &&
					d.getNumInputs() > 2) {
					return className(d.getInput(2), depth + 1);
				}
				return null;
			default:
				return null;
		}
	}

	// ---------------------------------------------------------------- pcode helpers

	private static final class Call {
		final boolean vm;
		final String member;

		Call(boolean vm, String member) {
			this.vm = vm;
			this.member = member;
		}
	}

	/** Identifies (*env)->X(...) / (*vm)->X(...) indirect calls by the struct field used. */
	private Call classify(PcodeOp op) {
		if (op.getOpcode() == PcodeOp.CALL) {
			return classifyCppWrapper(op);
		}
		if (op.getOpcode() != PcodeOp.CALLIND) {
			return null;
		}
		PcodeOp d = skipCasts(op.getInput(0).getDef());
		if (d == null || d.getOpcode() != PcodeOp.LOAD) {
			return null;
		}
		Varnode ptr = d.getInput(1);
		long off = 0;
		Varnode base = ptr;
		PcodeOp pd = skipCasts(ptr.getDef());
		if (pd != null && (pd.getOpcode() == PcodeOp.PTRSUB ||
			pd.getOpcode() == PcodeOp.INT_ADD) && pd.getInput(1).isConstant()) {
			off = pd.getInput(1).getOffset();
			base = pd.getInput(0);
		}
		HighVariable hv = base.getHigh();
		if (hv == null) {
			return null;
		}
		int[] levels = new int[1];
		String iface = JniTypes.interfaceBehind(hv.getDataType(), levels);
		if (iface == null || levels[0] != 1) {
			return null;
		}
		boolean vm = iface.equals(JniTypes.VM_STRUCT);
		Structure s = vm ? ap.types.vmStruct() : ap.types.envStruct();
		if (off < 0 || off >= s.getLength()) {
			return null;
		}
		DataTypeComponent comp = s.getComponentAt((int) off);
		if (comp == null || comp.getOffset() != off || comp.getFieldName() == null) {
			return null;
		}
		return new Call(vm, comp.getFieldName());
	}

	/**
	 * C++ builds without inlining (-O0 / debug) call the jni.h wrappers directly:
	 * _JNIEnv::RegisterNatives(this=env, clazz, methods, n). Same argument layout as the
	 * indirect call (input1 = env/vm), so they are handled the same way.
	 */
	private Call classifyCppWrapper(PcodeOp op) {
		Function callee = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
		if (callee == null) {
			return null;
		}
		if (callee.isThunk()) {
			Function t = callee.getThunkedFunction(true);
			if (t != null) {
				callee = t;
			}
		}
		String ns = callee.getParentNamespace().getName();
		if (ns.equals("_JNIEnv") || ns.equals("JNIEnv_")) {
			return new Call(false, callee.getName());
		}
		if (ns.equals("_JavaVM") || ns.equals("JavaVM_")) {
			return new Call(true, callee.getName());
		}
		return null;
	}

	private static PcodeOp skipCasts(PcodeOp d) {
		while (d != null && (d.getOpcode() == PcodeOp.CAST || d.getOpcode() == PcodeOp.COPY)) {
			Varnode in = d.getInput(0);
			if (in.isConstant()) {
				return d;
			}
			d = in.getDef();
		}
		return d;
	}

	private Long stackOffset(Varnode v) {
		PcodeOp d = skipCasts(v.getDef());
		if (d == null || d.getOpcode() != PcodeOp.PTRSUB) {
			return null;
		}
		Varnode base = d.getInput(0);
		Varnode c = d.getInput(1);
		if (!c.isConstant() || !base.isRegister() || sp == null ||
			!base.getAddress().equals(sp.getAddress())) {
			return null;
		}
		long off = c.getOffset();
		if (c.getSize() <= 4) {
			off = (int) off;
		}
		return off;
	}

	private Long constValue(Varnode v) {
		if (v.isConstant()) {
			return v.getOffset();
		}
		PcodeOp d = skipCasts(v.getDef());
		if (d != null && (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST) &&
			d.getInput(0).isConstant()) {
			return d.getInput(0).getOffset();
		}
		return null;
	}

	private Address constAddress(Varnode v) {
		if (v == null) {
			return null;
		}
		Long val = null;
		if (v.isConstant()) {
			val = v.getOffset();
		}
		else {
			PcodeOp d = skipCasts(v.getDef());
			if (d != null) {
				if ((d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST) &&
					d.getInput(0).isConstant()) {
					val = d.getInput(0).getOffset();
				}
				else if (d.getOpcode() == PcodeOp.PTRSUB && d.getInput(0).isConstant() &&
					d.getInput(1).isConstant()) {
					val = d.getInput(0).getOffset() + d.getInput(1).getOffset();
				}
				else if (d.getOpcode() == PcodeOp.INT_ADD && d.getInput(0).isConstant() &&
					d.getInput(1).isConstant()) {
					val = d.getInput(0).getOffset() + d.getInput(1).getOffset();
				}
			}
		}
		if (val == null) {
			return null;
		}
		try {
			Address a = space.getAddress(val);
			return program.getMemory().contains(a) ? a : null;
		}
		catch (Exception e) {
			return null;
		}
	}
}
