.PHONY: run test benchmark burst

run:
	PYTHONPATH=src python3 -m voiceguard.demo

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

benchmark:
	PYTHONPATH=src python3 tests/benchmarks/benchmark.py --input src/voiceguard/sample_calls.jsonl --calls 1000

burst:
	PYTHONPATH=src python3 tests/benchmarks/burst.py --calls 100 --workers 4 --rates 23 60
