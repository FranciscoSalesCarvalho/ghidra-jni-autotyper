# ghidra-jni-autotyper

A Ghidra 12.2 analyzer that auto-types Android JNI native libraries. Import a `.so` and it comes out typed, reading the Java signatures straight from the APK's DEX — no JADX, no manual `.gdt` loading.

## See it in action

The same function before and after the analyzer runs — signature, parameter
types and a plate comment with the Java prototype, all applied automatically.

![Before and after: JNI Auto Typer](docs/jni-before-after-annotated.png)

An auto-analysis pass for Android native libraries. Import a `.so` and it comes out typed:

- **JNI types** (`JNIEnv`, `JavaVM`, `jobject`… in `/JNI`) are created inside the program from an embedded header. Nothing has to be loaded in the Data Type Manager.
- **`JNI_OnLoad` / `JNI_OnUnload`** are typed as `(JavaVM *vm, void *reserved)`. The `env` filled by `vm->GetEnv(&env)` / `AttachCurrentThread(&env)` becomes a typed local.
- **`Java_*` exports** get the full Java signature: `jstring`, `jbyteArray`, `jclass` for static or `jobject` for instance methods. A plate comment shows the Java prototype.
- **`RegisterNatives`**:
  - `JNINativeMethod[]` tables in data are found and typed.
  - Calls to `env->RegisterNatives(...)` are followed, and the class name comes from `FindClass("...")`.
  - Target functions are renamed `Java_<class>_<method>`, and the helper is renamed `jniRegisterNatives_<class>`.
- **`JNIEnv*` propagation** into helper functions that receive `env` (default depth 2).

## Where the Java signatures come from (fallback chain)

| # | Source | What you get |
|---|--------|--------------|
| 1 | Frida runtime dump of `RegisterNatives` (option) | exact, even with encrypted/packed strings |
| 2 | DEX read **directly from the APK** with dexlib2 (bundled with Ghidra) | exact types and static/instance. **JADX is not needed.** |
| 3 | `JNINativeMethod` tables + `RegisterNatives` calls in the binary | exact types from the signature string. The class comes from `FindClass` or from the DEX |
| 4 | Long mangled name `Java_..__<args>` | argument types (the return type is unknown) |
| 5 | Short mangled name only | `env` + `this/class` typed, other params as detected, plus a **bookmark** "JNI signature unresolved" |

The APK is located automatically, in this order:

1. The **Analysis Options** path (`Analysis > Analyze All Open… > JNI Auto Typer > APK / DEX file`).
2. The **container the `.so` was imported from**. For example, open the APK in Ghidra (File > Open File System…) and import `lib/arm64-v8a/libfoo.so` from inside it.
3. **APK / split APKs / unzipped `classes*.dex` next to the `.so`**, walking up to 5 folders. If there are several APKs, the one containing that `.so` wins.

If you forgot the APK, use either of these:

- *Analysis > One Shot > JNI Auto Typer*, after setting the option.
- The **`JniAutoTyperRerun.java`** script (Script Manager > Android.JNI). It asks for the APK (and optionally the Frida JSON) and re-runs the analyzer. Fallback results are upgraded in place, and signatures you edited by hand (`USER_DEFINED`) are never touched unless you enable *Overwrite user-defined signatures*.

Headless:

```bash
analyzeHeadless /proj P -import libfoo.so                     # auto-discovery
analyzeHeadless /proj P -process libfoo.so -noanalysis \
  -postScript JniAutoTyperRerun.java /path/app.apk [/path/dump.json]
```

## Packed / obfuscated apps: Frida dump

```bash
frida -U -f com.target.app -l data/frida/jni_registernatives_dump.js
adb pull /data/local/tmp/jni_registernatives_<pid>.json
```

Set *Runtime RegisterNatives dump (JSON)* or pass it to `JniAutoTyperRerun.java`. Entries are matched by module name and module-relative offset, and the ARM Thumb bit is handled.

## Install

Ghidra 12.2 → *File > Install Extensions… > +* → choose the zip → restart. Then *Analysis > Auto Analyze* shows **JNI Auto Typer** (enabled by default for ELF files that have `JNI_OnLoad` or `Java_*`).

## Build

Ghidra 12.2 jars are Java 25 class files, so building needs **JDK 25**.

```bash
# Gradle-free (the build used for the tested release)
JAVA_HOME=/path/to/jdk-25 ./build.sh "$PWD" /path/to/ghidra_12.2_PUBLIC dist
# or the standard Ghidra way (Gradle >= 9.1)
gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
```

The extension zip only installs on the Ghidra version it was built against. Rebuild it for other versions.

## Tested

Tested headless on Ghidra 12.2 with a test library (AArch64 and ARM32/Thumb) that has static exports, overloaded exports (`__` long names), `_1` escapes, a `RegisterNatives` table registered through a helper, and an export missing from the DEX. Scenarios covered:

- APK next to the `.so`
- import from inside an APK (FSRL)
- no APK at all
- the Frida JSON dump only
- a later re-run with the APK

## Limits

- Class names built at runtime (string decryption, `FindClass` arguments computed with PIC on ARM32) are not resolved statically. The DEX lookup by name and signature, or the Frida dump, covers that.
- Encrypted `JNINativeMethod` strings → use the Frida dump.
- Parameter names are `p1..pN`, because DEX files rarely keep names. The Java types are in the parameter comments and the function plate comment.

## Credits

Inspired by [Ayrx/JNIAnalyzer](https://github.com/Ayrx/JNIAnalyzer), which pioneered applying JNI signatures in Ghidra. This project turns that idea into an auto-analyzer, reads the DEX itself (no JADX), and handles the C++ wrapper flavour and `RegisterNatives` tables.

## License

[Apache License 2.0](LICENSE). The embedded `jni_android.h` describes the public JNI interface; see [NOTICE](NOTICE).
