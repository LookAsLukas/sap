#!/usr/bin/env bash

# Build script for SAP client project (bash)
# Uses JDK 21 for this project only

export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
export PATH="$JAVA_HOME/bin:$PATH"

gradle "$@"
