#!/bin/bash

set -e
cd benchmark

echo "Running benchmarks."
go run .

echo "Generating plots."
python3 plotHigher.py

python3 plotHigherSparse.py
echo "Finished generating plots. Please check the folder 'results' for generated plots and data."
