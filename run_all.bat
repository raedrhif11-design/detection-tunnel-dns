@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist .venv (
  echo [0] Creation de l'environnement virtuel...
  python -m venv .venv
)
echo [1/5] Installation des dependances...
.venv\Scripts\python.exe -m pip install -q --upgrade pip
.venv\Scripts\python.exe -m pip install -q -r requirements.txt
echo.
echo [2/5] Construction du jeu de donnees (Tranco + simulateur d'exfiltration)...
.venv\Scripts\python.exe src\build_dataset.py
echo.
echo [3/5] Entrainement et evaluation...
.venv\Scripts\python.exe src\train.py
echo.
echo [4/5] Creation d'une capture reseau de demo...
.venv\Scripts\python.exe src\make_demo_pcap.py
echo.
echo [5/5] Detection sur la capture...
.venv\Scripts\python.exe src\detect_pcap.py data\demo.pcap
echo.
echo Termine. Resultats complets dans results.md
pause
