# Makefile for python3 virtual env setup

venv/: requirements.txt
	python3 -m venv venv
	venv/bin/pip install -r requirements.txt

run: venv/
	@rm -f log.txt
	@echo "Welcome to WireYapp..."
	@venv/bin/python3 src/main.py > log.txt 2>&1

clean:
	rm -rf venv/
	rm -rf src/__pycache__
	rm -f log.txt
