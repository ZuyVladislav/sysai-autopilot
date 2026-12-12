"""Кроссплатформенный локальный OCR для удалённого экрана (Tesseract + Windows WinRT OCR + PNG tEXt)."""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile
from pathlib import Path

from sysai_brain.vision.analyzer import LocalOcrVisionAnalyzer

_WINRT_OCR_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$imgPath = $env:SYSAI_OCR_IMG_PATH
if (-not $imgPath -or -not (Test-Path -LiteralPath $imgPath)) { exit 0 }

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Storage.FileAccessMode, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await-WinRT($op, $resultType) {
    $task = $asTaskGeneric.MakeGenericMethod($resultType).Invoke($null, @($op))
    $task.Wait() | Out-Null
    return $task.Result
}

$file = Await-WinRT ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = Await-WinRT ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await-WinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await-WinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) {
    $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
    if ($langs.Count -gt 0) {
        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langs[0])
    }
}
if ($null -eq $engine) { exit 0 }

$ocrResult = Await-WinRT ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$lines = $ocrResult.Lines | ForEach-Object { $_.Text }
[Console]::Out.Write(($lines -join "`n"))
"""


def _safe_which(binary: str) -> str | None:
    """Ищет бинарник в PATH без падения при эмуляции `sys.platform == 'win32'` на POSIX."""
    try:
        return shutil.which(binary)
    except AttributeError:
        return None


async def run_tesseract_ocr(
    png_bytes: bytes,
    *,
    tesseract_bin: str = "tesseract",
    lang: str = "rus+eng",
    timeout_secs: float = 10.0,
) -> str:
    """Извлекает текст через локальный Tesseract CLI (без shell)."""
    resolved = _safe_which(tesseract_bin)
    if not resolved:
        return ""
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
        tmp.write(png_bytes)
        tmp_path = Path(tmp.name)
    try:
        proc = await asyncio.create_subprocess_exec(
            resolved,
            str(tmp_path),
            "stdout",
            "-l",
            lang,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_secs)
        return stdout.decode("utf-8", errors="replace").strip()
    except (OSError, TimeoutError):
        return ""
    finally:
        tmp_path.unlink(missing_ok=True)


async def run_windows_winrt_ocr(
    png_bytes: bytes,
    *,
    timeout_secs: float = 12.0,
) -> str:
    """Нативный локальный OCR Windows 10/11 (`Windows.Media.Ocr.OcrEngine`), без установки Tesseract.

    Путь к файлу передаётся строго через переменную окружения `SYSAI_OCR_IMG_PATH` (без интерполяции).
    """
    if sys.platform != "win32" or os.name != "nt":
        return ""
    ps_bin = _safe_which("powershell.exe") or _safe_which("powershell")
    if not ps_bin:
        return ""

    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
        tmp.write(png_bytes)
        tmp_path = Path(tmp.name)

    env = os.environ.copy()
    env["SYSAI_OCR_IMG_PATH"] = str(tmp_path)
    try:
        proc = await asyncio.create_subprocess_exec(
            ps_bin,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _WINRT_OCR_PS_SCRIPT,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_secs)
        if proc.returncode != 0:
            return ""
        return stdout.decode("utf-8", errors="replace").strip()
    except (OSError, TimeoutError):
        return ""
    finally:
        tmp_path.unlink(missing_ok=True)


async def extract_local_ocr_text(
    png_bytes: bytes,
    *,
    tesseract_bin: str = "tesseract",
    prefer_winrt_on_windows: bool = True,
) -> tuple[str, str]:
    """Локально извлекает текст со скриншота (возвращает `(text, engine_used)`).

    Ни один байт изображения не отправляется в облако.
    Порядок: Tesseract (если в PATH) -> Windows WinRT OCR (на Windows 10/11) -> PNG `tEXt` чанки.
    """
    # 1. Сначала пробуем Tesseract, если установлен
    if _safe_which(tesseract_bin):
        text = await run_tesseract_ocr(png_bytes, tesseract_bin=tesseract_bin)
        if text:
            return text, "tesseract"

    # 2. На Windows 10/11 — нативный WinRT OCR (из коробки, поддерживает ru + en-US)
    if sys.platform == "win32" and os.name == "nt" and prefer_winrt_on_windows:
        text = await run_windows_winrt_ocr(png_bytes)
        if text:
            return text, "winrt_ocr"

    # 3. Детерминированный фолбэк (PNG tEXt чанки для тестов / CI без GUI)
    chunk_text = LocalOcrVisionAnalyzer._extract_png_text_chunks(png_bytes).strip()
    if chunk_text:
        return chunk_text, "png_text_chunk"

    return "", "none"
