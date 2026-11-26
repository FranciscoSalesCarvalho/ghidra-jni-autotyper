## ghidra-jni-autotyper v1.0.0 — Ghidra 12.2

A Ghidra analyzer that auto-types Android JNI native libraries. Import a `.so` and it comes
out typed, reading the Java signatures straight from the APK's DEX — no JADX, no manual
`.gdt` loading.

### Install
1. Download `ghidra_12.2_PUBLIC_20261126_JniAutoTyper.zip` below.
2. In Ghidra: **File → Install Extensions → +**, select the zip, then restart.
3. Open a `.so`; **JNI Auto Typer** runs during auto-analysis (and is listed under
   Analysis → Auto Analyze).

> Requires Ghidra **12.2**. The zip is tied to this exact version — for other versions,
> build from source.

### What it does
- Creates JNI types (`JNIEnv`, `JavaVM`, `jobject`, `JNINativeMethod`…) in the program — no `.gdt` needed.
- Types `JNI_OnLoad` and the `env` from `GetEnv` / `AttachCurrentThread`.
- Types `Java_*` exports with full Java signatures from the APK's DEX (no JADX).
- Follows `RegisterNatives` (C and C++ wrapper flavours) and resolves the class from `FindClass`.
- Propagates `JNIEnv*` into helper functions.
- Fallback chain: Frida runtime dump → DEX → in-binary tables → mangled names.

### Packed / obfuscated apps
Use `data/frida/jni_registernatives_dump.js` to capture dynamically registered methods, then
point the analyzer (or `JniAutoTyperRerun.java`) at the JSON.

### Build from source
```bash
JAVA_HOME=/path/to/jdk-25 ./build.sh "$PWD" /path/to/ghidra_12.2_PUBLIC dist
```

See the [CHANGELOG](CHANGELOG.md) for the full list.
