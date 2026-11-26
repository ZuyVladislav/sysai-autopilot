"""Read-Only модуль Vision и OCR (`sysai-brain/vision`)."""

from sysai_brain.vision.analyzer import (
    LocalOcrVisionAnalyzer,
    MockVisionAnalyzer,
    OpenAICompatibleVisionAnalyzer,
    VisionAnalyzer,
    VisualEvidence,
)

__all__ = [
    "LocalOcrVisionAnalyzer",
    "MockVisionAnalyzer",
    "OpenAICompatibleVisionAnalyzer",
    "VisionAnalyzer",
    "VisualEvidence",
]
