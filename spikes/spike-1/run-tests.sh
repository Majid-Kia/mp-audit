#!/bin/bash
# Runs the suites as independent groups at the same time. Each rig has its own databases, topic and ports.
cd "$(dirname "$0")" && mkdir -p .run/results && rm -f .run/results/*.log .run/load.txt .run/recovery.txt
set -e
dotnet build src/Spike.Orders -c Release --nologo -v q -o .run/orders
dotnet build src/Spike.AuditHost -c Release --nologo -v q -o .run/audithost
dotnet build tests/Spike.Tests -c Release --nologo -v q
set +e
base=21000
group() { # name, filter, threads
  base=$((base + 500))
  PORT_BASE=$base dotnet test tests/Spike.Tests -c Release --no-build --nologo --logger 'console;verbosity=normal' --filter "$2" -- xUnit.MaxParallelThreads=$3 > ".run/results/$1.log" 2>&1 &
}
# The load test gets the machine to itself; beside it runs only the recovery test, which mostly waits.
group recovery 'FullyQualifiedName~RecoveryBy' 2
group load     'FullyQualifiedName~OutboxLoad|FullyQualifiedName~RelayLoad' 2
wait $!
group paths    'FullyQualifiedName~OutboxPaths|FullyQualifiedName~RelayPaths' 2
group kill     'FullyQualifiedName~OutboxKill|FullyQualifiedName~RelayKill' 1
group outage   'FullyQualifiedName~Audit_database_outage' 1
group collect  'FullyQualifiedName~CollectorTests&FullyQualifiedName!~Audit_database_outage' 1
group limits   'FullyQualifiedName~DirectOutboxLimits' 1
group broker   'FullyQualifiedName~BrokerOutageTests' 1
wait
grep -hE '^ +(Passed|Failed) Spike' .run/results/*.log | sort
grep -hE '^(Total tests| +Passed:| +Failed:)' .run/results/*.log | awk '{s[$1]+=$NF} END {for (k in s) print k, s[k]}'
cat .run/load.txt .run/recovery.txt
