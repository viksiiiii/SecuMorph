@echo off
setlocal

cd /d "%~dp0"

set "FIRSTTEST_PORT=5100"
set "PYTHONPATH=%CD%\..\.deps;%CD%\..;%PYTHONPATH%"

echo Запуск уязвимого веб-приложения FirstTEST...
echo.
echo Адрес в браузере: http://127.0.0.1:%FIRSTTEST_PORT%/
echo Оставьте это окно открытым во время тестирования.
echo Нажмите Ctrl+C в этом окне, чтобы остановить сервер.
echo.

start "" "http://127.0.0.1:%FIRSTTEST_PORT%/"
python app.py

pause
