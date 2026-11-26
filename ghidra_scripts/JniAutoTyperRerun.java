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
// Re-runs JNI Auto Typer on the current program, asking for the APK/DEX (and optionally a
// Frida RegisterNatives dump). Use it when the .so was opened without its APK.
// Headless: -postScript JniAutoTyperRerun.java /path/app.apk [/path/dump.json]
//@category Android.JNI
//@menupath Analysis.JNI Auto Typer.Re-run with APK...
import java.io.File;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import jniautotyper.JniAutoTyperAnalyzer;

public class JniAutoTyperRerun extends GhidraScript {

	@Override
	protected void run() throws Exception {
		File apk;
		File dump = null;
		String[] args = getScriptArgs();
		if (args.length > 0) {
			apk = new File(args[0]);
			if (args.length > 1) {
				dump = new File(args[1]);
			}
		}
		else {
			apk = askFile("APK / APKS / XAPK / DEX / unzipped folder with the Java side", "Use");
			if (askYesNo(JniAutoTyperAnalyzer.NAME,
				"Also apply a Frida RegisterNatives dump (JSON)?")) {
				dump = askFile("Frida jni_registernatives_*.json", "Use");
			}
		}
		Options all = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		Options opts = all.getOptions(JniAutoTyperAnalyzer.NAME);
		JniAutoTyperAnalyzer analyzer = new JniAutoTyperAnalyzer();
		analyzer.registerOptions(opts, currentProgram);
		opts.setFile("APK / DEX file (optional)", apk);
		if (dump != null) {
			opts.setFile("Runtime RegisterNatives dump (JSON, optional)", dump);
		}
		analyzer.optionsChanged(opts, currentProgram);
		MessageLog log = new MessageLog();
		analyzer.added(currentProgram, currentProgram.getMemory(), monitor, log);
		println(log.toString());
	}
}
