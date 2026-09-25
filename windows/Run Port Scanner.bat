@echo off
start "Port Scanner" /min powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0PortScanner.ps1"
