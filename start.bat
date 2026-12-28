@echo off
chcp 65001 >nul
title Cockpit Tools 上号器
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo   没有找到 Node.js。请先安装 Node.js 22 或更新版本：https://nodejs.org/
  echo.
  pause
  exit /b 1
)

node -e "process.exit(Number(process.versions.node.split('.')[0])>=22?0:1)"
if errorlevel 1 (
  echo.
  echo   Node.js 版本太低（需要 22 以上），请到 https://nodejs.org/ 更新。
  echo.
  pause
  exit /b 1
)

node server.js
if errorlevel 1 (
  echo.
  echo   上号器已退出。如果上方有错误信息，请把它发给开发者。
  pause
)
