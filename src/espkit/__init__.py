"""espkit: Zero-dependency ESP32/ESP32-C3 flash dump, partition, image & NVS analyzer."""

from .image import ESPImageError, parse_esp_image
from .models import (
    ESPAppDescription,
    ESPImageInfo,
    FlashAnalysisReport,
    NVSEntry,
    PartitionEntry,
    SegmentInfo,
)
from .nvs import parse_nvs_partition
from .partitions import find_and_parse_partitions

__all__ = [
    "ESPImageError",
    "ESPAppDescription",
    "ESPImageInfo",
    "FlashAnalysisReport",
    "NVSEntry",
    "PartitionEntry",
    "SegmentInfo",
    "find_and_parse_partitions",
    "parse_esp_image",
    "parse_nvs_partition",
    "__version__",
]

__version__ = "0.2.0"
