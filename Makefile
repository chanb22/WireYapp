# Makefile for python3 virtual env setup

venv/: requirements.txt
	python3 -m venv venv
	venv/bin/pip install -r requirements.txt

run: venv/
	venv/bin/python3 src/main.py

clean:
	rm -rf venv/
	rm -rf __pycache__
