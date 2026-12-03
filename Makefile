.PHONY: run test benchmark burst

run:
	python3 -m compileall -q src
	PYTHONPATH=src python3 -m voiceguard --input data/sample_calls.jsonl --db voiceguard.sqlite3

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

benchmark:
	PYTHONPATH=src python3 benchmarks/benchmark.py --input data/sample_calls.jsonl --calls 1000

burst:
	PYTHONPATH=src python3 benchmarks/burst.py --calls 100 --workers 4 --rates 23 60
