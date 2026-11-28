"""Кроссплатформенная геометрия экрана: авто-калибровка вьюпорта и контурный детектор UI (Pillow)."""

from __future__ import annotations

import io
import struct
import zlib

from PIL import Image, ImageChops

from sysai_brain.remote_gui.models import UiElement, ViewportBox


def _rgb_pixel(img: Image.Image, x: int, y: int) -> tuple[int, int, int]:
    px = img.getpixel((x, y))
    if isinstance(px, tuple) and len(px) >= 3:
        return int(px[0]), int(px[1]), int(px[2])
    val = int(px) if isinstance(px, (int, float)) else 0
    return val, val, val


def _is_dark(rgb: tuple[int, int, int], threshold: int = 25) -> bool:
    return rgb[0] < threshold and rgb[1] < threshold and rgb[2] < threshold


def detect_viewport(png_bytes: bytes, *, dark_threshold: int = 25) -> ViewportBox:
    """Определяет полезный вьюпорт рабочего стола, отсекая тёмные полосы letterboxing.

    Алгоритм портирован из `anydesk-mcp` (`WindowOperations.cs`) в чистый кроссплатформенный Python+Pillow:
    сканирует от 4 краёв внутрь в пределах внешней 1/3 кадра с 20 контрольными сэмплами по линии;
    если >=90% сэмплов тёмные (`R,G,B < 25`), граница сдвигается внутрь.
    """
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    w, h = img.size

    if w < 100 or h < 100:
        return ViewportBox(
            x=0,
            y=0,
            width=max(1, w),
            height=max(1, h),
            u=0.0,
            v=0.0,
            norm_width=1.0,
            norm_height=1.0,
            has_letterboxing=False,
        )

    samples = 20
    xs = [min(w - 1, int(w * (i + 0.5) / samples)) for i in range(samples)]
    ys = [min(h - 1, int(h * (i + 0.5) / samples)) for i in range(samples)]

    max_top = h // 3
    max_bottom = h // 3
    max_left = w // 3
    max_right = w // 3

    top = 0
    while top < max_top:
        dark_cnt = sum(1 for x in xs if _is_dark(_rgb_pixel(img, x, top), dark_threshold))
        if dark_cnt / samples >= 0.90:
            top += 1
        else:
            break

    bottom = h - 1
    while (h - 1 - bottom) < max_bottom and bottom > top + 100:
        dark_cnt = sum(1 for x in xs if _is_dark(_rgb_pixel(img, x, bottom), dark_threshold))
        if dark_cnt / samples >= 0.90:
            bottom -= 1
        else:
            break

    left = 0
    while left < max_left:
        dark_cnt = sum(1 for y in ys if _is_dark(_rgb_pixel(img, left, y), dark_threshold))
        if dark_cnt / samples >= 0.90:
            left += 1
        else:
            break

    right = w - 1
    while (w - 1 - right) < max_right and right > left + 100:
        dark_cnt = sum(1 for y in ys if _is_dark(_rgb_pixel(img, right, y), dark_threshold))
        if dark_cnt / samples >= 0.90:
            right -= 1
        else:
            break

    vp_w = max(100, right - left + 1)
    vp_h = max(100, bottom - top + 1)
    if left + vp_w > w:
        vp_w = w - left
    if top + vp_h > h:
        vp_h = h - top

    has_lb = left > 5 or top > 5 or (w - (left + vp_w)) > 5 or (h - (top + vp_h)) > 5

    return ViewportBox(
        x=left,
        y=top,
        width=vp_w,
        height=vp_h,
        u=round(left / w, 4),
        v=round(top / h, 4),
        norm_width=round(vp_w / w, 4),
        norm_height=round(vp_h / h, 4),
        has_letterboxing=has_lb,
    )


def _rgb_diff(a: tuple[int, int, int], b: tuple[int, int, int]) -> int:
    return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])


def detect_ui_elements(
    png_bytes: bytes,
    *,
    max_elements: int = 30,
    contrast_threshold: int = 35,
) -> list[UiElement]:
    """Локальный контурный детектор бестекстовых UI-элементов (кнопки, поля ввода, иконки) без нейросетей.

    Портирован из алгоритма `UiAutomationCommands.cs` (`anydesk-mcp`):
    обход по сетке с шагом 18 px, поиск резкого RGB-перепада (>35), трассировка ширины (30..450)
    и высоты (20..90), фильтрация перекрытий, сортировка сверху-вниз / слева-направо.
    """
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    w, h = img.size
    if w < 100 or h < 100:
        return []

    raw_boxes: list[tuple[int, int, int, int]] = []
    step_probe = 6
    grid_step = 18

    for y in range(40, h - 40, grid_step):
        for x in range(20, w - 40, grid_step):
            c_left = _rgb_pixel(img, x, y)
            c_in = _rgb_pixel(img, min(w - 1, x + step_probe), y)
            if _rgb_diff(c_left, c_in) <= contrast_threshold:
                continue

            # Трассируем правую границу внутри однородной области элемента
            right = x + step_probe
            limit_right = min(w - 2, x + 450)
            while right < limit_right:
                c_next = _rgb_pixel(img, right, y)
                if _rgb_diff(c_in, c_next) > contrast_threshold:
                    break
                right += 2

            elem_w = right - x
            if elem_w < 30 or elem_w > 450:
                continue

            # Трассируем верхнюю и нижнюю границы по горизонтальному центру элемента
            mid_x = x + elem_w // 2
            c_mid = _rgb_pixel(img, mid_x, y)

            top = y
            limit_top = max(1, y - 80)
            while top > limit_top:
                if _rgb_diff(c_mid, _rgb_pixel(img, mid_x, top - 1)) > contrast_threshold:
                    break
                top -= 1

            bottom = y
            limit_bottom = min(h - 2, y + 80)
            while bottom < limit_bottom:
                if _rgb_diff(c_mid, _rgb_pixel(img, mid_x, bottom + 1)) > contrast_threshold:
                    break
                bottom += 1

            elem_h = bottom - top + 1
            if elem_h < 20 or elem_h > 90:
                continue

            raw_boxes.append((x, top, elem_w, elem_h))

    # Дедупликация пересекающихся прямоугольников
    deduped: list[tuple[int, int, int, int]] = []
    for bx, by, bw, bh in raw_boxes:
        overlaps = False
        for ex, ey, ew, eh in deduped:
            if bx < ex + ew and bx + bw > ex and by < ey + eh and by + bh > ey:
                overlaps = True
                break
        if not overlaps:
            deduped.append((bx, by, bw, bh))

    # Сортировка сверху-вниз, затем слева-направо
    deduped.sort(key=lambda b: (b[1] // 20, b[0]))
    deduped = deduped[:max_elements]

    elements: list[UiElement] = []
    for idx, (bx, by, bw, bh) in enumerate(deduped, start=1):
        kind: str
        if bw > 3.5 * bh:
            kind = "input"
        elif bw <= 45 and bh <= 45:
            kind = "icon_button"
        else:
            kind = "button"
        cx = bx + bw / 2.0
        cy = by + bh / 2.0
        elements.append(
            UiElement(
                index=idx,
                kind=kind,  # type: ignore[arg-type]
                x=bx,
                y=by,
                width=bw,
                height=bh,
                u=round(cx / w, 4),
                v=round(cy / h, 4),
            )
        )
    return elements


def frames_visually_changed(
    before_png: bytes, after_png: bytes, *, min_mean_delta: float = 0.8
) -> bool:
    """Сравнивает два PNG кадра и сообщает, произошло ли заметное визуальное изменение."""
    if before_png == after_png:
        return False
    img_a = Image.open(io.BytesIO(before_png)).convert("RGB").resize((160, 90))
    img_b = Image.open(io.BytesIO(after_png)).convert("RGB").resize((160, 90))
    diff = ImageChops.difference(img_a, img_b)
    hist = diff.histogram()
    total_channels = 160 * 90 * 3
    weighted_sum = sum((i % 256) * count for i, count in enumerate(hist))
    return (weighted_sum / total_channels) >= min_mean_delta


def embed_png_text_chunk(png_bytes: bytes, key: str, value: str) -> bytes:
    """Встраивает стандартный PNG `tEXt` чанк (для детерминированных тестов/evals без tesseract)."""
    if len(png_bytes) < 20 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Ожидается валидный PNG")
    iend_marker = b"IEND"
    iend_pos = png_bytes.rfind(iend_marker)
    if iend_pos < 4:
        raise ValueError("Не найден чанк IEND в PNG")
    insert_at = iend_pos - 4
    data = key.encode("latin-1", "replace") + b"\x00" + value.encode("utf-8")
    crc = zlib.crc32(b"tEXt" + data) & 0xFFFFFFFF
    chunk = struct.pack(">I", len(data)) + b"tEXt" + data + struct.pack(">I", crc)
    return png_bytes[:insert_at] + chunk + png_bytes[insert_at:]
