@echo off
setlocal

cd /d "%~dp0"

set "SECONDTEST_PORT=5200"
set "PYTHONPATH=%CD%\..\.deps;%CD%\..;%PYTHONPATH%"

echo Запуск веб-приложения SECONDtest...
echo.
echo Адрес в браузере: http://127.0.0.1:%SECONDTEST_PORT%/
echo Оставьте это окно открытым во время тестирования.
echo Нажмите Ctrl+C в этом окне, чтобы остановить сервер.
echo.

start "" "http://127.0.0.1:%SECONDTEST_PORT%/"
python app.py

pause
