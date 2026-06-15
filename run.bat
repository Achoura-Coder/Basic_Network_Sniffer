@echo off
REM Basic Network Sniffer launcher for Windows
REM Runs sniffer with Python 3.12 (which has Scapy installed)
setlocal enabledelayedexpansion
cd /d "%~dp0"
"C:\Python312\python.exe" sniffer.py %*
