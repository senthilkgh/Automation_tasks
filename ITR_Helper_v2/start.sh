#!/bin/bash
# ITR Helper Quick Start Script
echo "Checking dependencies..."
pip install flask flask-cors pdfplumber -q

echo "Starting ITR Helper backend..."
echo "Open in browser: http://localhost:5050"
python3 itr_server.py
