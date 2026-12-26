#!/usr/bin/env bash
# Runs the C# check. The bindings use C# 12 (fine on .NET 8, as the Windows app uses); for an older SDK the only
# C# 12 lines, `if (length == 0) { return []; }`, are dropped from a copy: the array made right after is empty anyway.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p obj
perl -0pe 's/\n\s*if \(length == 0\) \{\n\s*return \[\];\n\s*\}\n/\n/g' ../../bindings/cs/vaultspec_pass_ffi.cs > obj/bindings-net6.cs
DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet run
