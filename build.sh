#!/bin/bash
# Gradle-free build (javac + jar), the one used to test this release.
# usage: ./build.sh <project dir> <ghidra install dir> <out dir>
set -e
P=$1; G=$2; OUT=$3
VER=$(grep '^application.version=' $G/Ghidra/application.properties | cut -d= -f2)
CP=$(find $G/Ghidra -name "*.jar" | tr '\n' ':')
B=$(mktemp -d)
mkdir -p $B/classes $B/JniAutoTyper/lib
JAVAC=${JAVA_HOME:+$JAVA_HOME/bin/}javac
"$JAVAC" --release 21 -proc:none -nowarn -cp "$CP" -d $B/classes $P/src/main/java/jniautotyper/*.java
cp -r $P/src/main/resources/* $B/classes/
JAR=${JAVA_HOME:+$JAVA_HOME/bin/}jar
(cd $B/classes && "$JAR" cf $B/JniAutoTyper/lib/JniAutoTyper.jar .)
sed "s/@extversion@/$VER/" $P/extension.properties > $B/JniAutoTyper/extension.properties
cp $P/Module.manifest $B/JniAutoTyper/
for d in ghidra_scripts data; do [ -d $P/$d ] && cp -r $P/$d $B/JniAutoTyper/; done
for f in README.md LICENSE build.gradle; do [ -f $P/$f ] && cp $P/$f $B/JniAutoTyper/; done
mkdir -p $OUT
ZIP=$OUT/ghidra_${VER}_PUBLIC_$(date +%Y%m%d)_JniAutoTyper.zip
rm -f $ZIP; (cd $B && zip -q -r $ZIP JniAutoTyper)
echo $ZIP
