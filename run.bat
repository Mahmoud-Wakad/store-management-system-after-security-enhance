@echo off
echo ==========================================
echo   Store Management - Network Security
echo ==========================================
echo.

echo [1/3] Installing required packages...
pip install flask flask-cors bcrypt pyjwt

echo.
echo [2/3] Packages installed successfully!
echo.
echo [3/3] Starting the server...
echo.
echo  Open your browser at: http://127.0.0.1:5000
echo  Press CTRL+C to stop the server
echo.

python app.py
pause
