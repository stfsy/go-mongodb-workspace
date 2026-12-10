#!/bin/bash

set -euo pipefail

: "${MONGODB_URI:?MONGODB_URI must be set for the test suite}"

go test -cover -timeout 30s ./...