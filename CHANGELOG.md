# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-26

First public release. Targets Ghidra 12.2.

### Added
- Auto-analysis pass (`JNI Auto Typer`) for Android ELF libraries, enabled by default
  when a `.so` exports `JNI_OnLoad` or any `Java_*` symbol.
- JNI data types (`JNIEnv`, `JavaVM`, `jobject`, `JNINativeMethod`, …) created inside the
  program under `/JNI` from an embedded header — no `.gdt` to load by hand.
- Typing of `JNI_OnLoad` / `JNI_OnUnload`, and of the `env` filled by
  `GetEnv` / `AttachCurrentThread`.
- Full Java signatures for `Java_*` exports, read straight from the APK's DEX with dexlib2
  (no JADX required). Static vs. instance is resolved, so the second argument is typed
  `jclass` or `jobject`.
- Automatic APK/DEX discovery: analyzer option → the container the `.so` was imported from
  (FSRL) → APK / split APKs / unzipped `classes*.dex` next to the `.so`.
- `RegisterNatives` support: finds `JNINativeMethod[]` tables in data, follows
  `RegisterNatives` calls (both the C `(*env)->RegisterNatives` and the C++
  `_JNIEnv::RegisterNatives` wrapper flavours), and resolves the class from `FindClass`.
- `JNIEnv*` propagation into helper functions that receive `env` (configurable depth).
- Fallback chain for signatures: Frida runtime dump → DEX → in-binary tables →
  long mangled names → short mangled names (with a bookmark when unresolved).
- Frida script `data/frida/jni_registernatives_dump.js` to capture dynamically registered
  methods from packed/obfuscated apps.
- `JniAutoTyperRerun.java` script to re-apply the analyzer with an APK (and optional Frida
  dump) when the library was first opened without its APK.
- `build.sh` (javac/jar) and `build.gradle` for building against a given Ghidra install.

### Notes
- The extension zip is tied to the exact Ghidra version it is built against (12.2 here).
- Parameter names are `p1..pN`; the Java types are in the parameter and plate comments,
  because DEX files rarely keep parameter names.

[1.0.0]: https://github.com/<your-user>/ghidra-jni-autotyper/releases/tag/v1.0.0
