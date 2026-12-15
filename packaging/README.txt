DiagnostIQ for Windows
======================

Start DiagnostIQ.exe. Windows asks for administrator permission because
app tracing reads system events. The dashboard opens in your browser at
http://127.0.0.1:8765 and the black window shows that it is running.
Close that window to stop DiagnostIQ.

Live       watches CPU, memory, disk and network and flags anything unusual.
Profile    runs a program built with DiagnostIQ's C library and records every
           function call: how often, how long, memory and call stacks, then
           finds the slow functions. A demo program is included.
Trace      records the files, registry settings and network connections of
           any app, then writes a report.
Security   checks the dependencies of a Python, Java or C/C++ project
           against NIST NVD and blocks at a CVSS limit. "Scan and fix" on a
           Python project also needs Python 3.9 or newer installed
           (python.org), because it builds a clean test environment for the
           upgraded packages. For Java and C/C++ it proposes the safe
           versions for your own build to test.
Reports    every saved report, as a web page or PDF. PDFs need Microsoft
           Edge or Google Chrome, which Windows already has.
Settings   choose the AI used in reports: your own API key, Ollama on this
           PC, or off.

Reports are saved inside this folder, next to DiagnostIQ.exe.
