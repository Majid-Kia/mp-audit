#!/usr/bin/env bash
# Builds in Release and runs every test against real PostgreSQL, Kafka and RabbitMQ. Arguments go to "dotnet test".
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose -f eng/compose.test.yaml up -d --wait
export MPAUDIT_TEST_POSTGRESQL="Host=localhost;Port=54339;Username=mpaudit;Password=mpaudit;Database=mpaudit_it"
export MPAUDIT_TEST_KAFKA="127.0.0.1:59104"
export MPAUDIT_TEST_RABBITMQ="amqp://mpaudit:mpaudit@127.0.0.1:59672"
dotnet test MPAudit.slnx -c Release "$@"
