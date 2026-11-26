/*
 * JNI Auto Typer - runtime RegisterNatives dump (Frida 16 / 17).
 *
 * Use when the JNINativeMethod strings are built/decrypted at runtime (packers, obfuscators),
 * so nothing static can see them.
 *
 *   frida -U -f com.example.app -l jni_registernatives_dump.js
 *   adb pull /data/local/tmp/jni_registernatives_<pid>.json
 *
 * Then in Ghidra: Analysis Options > JNI Auto Typer > "Runtime RegisterNatives dump (JSON)"
 * and run Analysis > One Shot > JNI Auto Typer (or the JniAutoTyperRerun.java script).
 */
'use strict';

const OUT = '/data/local/tmp/jni_registernatives_' + Process.id + '.json';
const results = [];
const seen = new Set();

function className(clazz) {
  try {
    if (typeof Java !== 'undefined' && Java.available) {
      const env = Java.vm.tryGetEnv();
      if (env !== null) {
        return env.getClassName(clazz);
      }
    }
  } catch (e) { /* ignore */ }
  return null;
}

function save() {
  try {
    const f = new File(OUT, 'w');
    f.write(JSON.stringify(results, null, 1));
    f.close();
  } catch (e) {
    console.log('[jni] could not write ' + OUT + ': ' + e);
  }
}

function onRegisterNatives(args) {
  const clazz = args[1];
  const methods = args[2];
  const count = args[3].toInt32();
  const cls = className(clazz);
  const step = Process.pointerSize * 3;
  for (let i = 0; i < count; i++) {
    const entry = methods.add(i * step);
    const name = entry.readPointer().readCString();
    const sig = entry.add(Process.pointerSize).readPointer().readCString();
    const fn = entry.add(Process.pointerSize * 2).readPointer();
    const mod = Process.findModuleByAddress(fn);
    if (mod === null) {
      continue;
    }
    const rec = {
      module: mod.name,
      class: cls,
      name: name,
      sig: sig,
      offset: '0x' + fn.sub(mod.base).toString(16)
    };
    const key = rec.module + rec.offset + rec.name;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    results.push(rec);
    console.log('[jni] ' + mod.name + '+' + rec.offset + '  ' + (cls || '?') + '.' + name + sig);
  }
  save();
}

function hook() {
  const art = Process.findModuleByName('libart.so');
  if (art === null) {
    console.log('[jni] libart.so not loaded yet, retrying...');
    setTimeout(hook, 100);
    return;
  }
  let n = 0;
  art.enumerateSymbols().forEach(function (s) {
    // art::JNI<bool>::RegisterNatives(_JNIEnv*, _jclass*, JNINativeMethod const*, int)
    if (s.name.indexOf('art3JNI') !== -1 && s.name.indexOf('RegisterNatives') !== -1 &&
        s.name.indexOf('CheckJNI') === -1 && s.type === 'function') {
      Interceptor.attach(s.address, { onEnter: onRegisterNatives });
      n++;
    }
  });
  console.log('[jni] hooked ' + n + ' RegisterNatives implementation(s); writing ' + OUT);
}

hook();
