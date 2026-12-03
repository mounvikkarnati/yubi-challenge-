.PHONY: run test

run:
	PYTHONPATH=src python -m voiceguard --input data/sample_calls.jsonl --db voiceguard.sqlite3

test:
	PYTHONPATH=src python -m unittest discover -s tests -v
