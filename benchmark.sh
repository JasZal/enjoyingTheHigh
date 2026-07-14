#!/bin/bash

set -e
cd benchmark

echo "Running benchmarks."
go run .

echo "Generating plots."
python3 plotHigher.py

echo "Done."
