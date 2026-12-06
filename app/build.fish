#!/usr/bin/env fish

# Build script for SAP client project (fish shell)
# Uses JDK 21 for this project only

set -gx JAVA_HOME /usr/lib/jvm/java-21-openjdk
set -gx PATH $JAVA_HOME/bin $PATH

gradle $argv
