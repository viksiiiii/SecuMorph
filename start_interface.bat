@echo off
setlocal

cd /d "%~dp0"

set "PYTHONPATH=%CD%\.deps;%CD%;%PYTHONPATH%"
set "SCANNER_UI_PORT=8000"

echo Запуск анализатора безопасности веб-приложений...
echo.
echo Адрес в браузере: http://127.0.0.1:%SCANNER_UI_PORT%/
echo Оставьте это окно открытым во время работы с интерфейсом.
echo Нажмите Ctrl+C в этом окне, чтобы остановить сервер.
echo.

start "" "http://127.0.0.1:%SCANNER_UI_PORT%/"
python -m web_interface.app

pause
