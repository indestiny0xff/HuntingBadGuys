"""File type labels: signature, then text kind, then extension."""

from __future__ import annotations

import pytest

from app.services.efa_svc import _detect_magic


@pytest.mark.parametrize(
    ("data", "ext", "label"),
    [
        (b'Sub AutoOpen()\n Shell "x"\nEnd Sub\n', ".vba", "VBScript / VBA Source"),
        (b"function a(){var b=1}", ".js", "JavaScript Source"),
        (b"powershell -enc AAAA\n", ".ps1", "PowerShell Script"),
        (b"<!DOCTYPE html><html>", "", "HTML Document"),
        (b"\xef\xbb\xbf<?php echo 1;", "", "PHP Script"),
        (b'{"a": 1}', "", "JSON Data"),
        (b"@echo off\r\ndel x", "", "Batch Script"),
        (b"just some notes\n", ".txt", "Plain Text"),
        (b"just some notes\n", "", "Text"),
        (b"{\\rtf1 abc", "", "RTF Document"),
        (b"MZ\x90\x00", ".exe", "PE/Windows Executable"),
        (b"\xcf\xfa\xed\xfe" + bytes(20), "", "Mach-O 64-bit"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(20), "", "Java Class"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(20), "", "Mach-O Fat Binary"),
        (b"dex\n035\x00", "", "Android DEX"),
        (b"PK\x03\x04" + bytes(30), ".docm", "Word Document with Macros (OOXML)"),
        (b"PK\x03\x04" + bytes(30), ".jar", "Java Archive (JAR)"),
        (b"PK\x03\x04" + bytes(30), "", "ZIP Archive"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(30), ".xls", "Excel Workbook (legacy)"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(30), "", "OLE2 / MS Office (legacy)"),
        (bytes(257) + b"ustar" + bytes(300), "", "TAR Archive"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 " + bytes(300), "", "WebP Image"),
        (b"\x00\x00\x00\x18ftypmp42" + bytes(300), "", "MP4 / ISO Media"),
        (b"SQLite format 3\x00" + bytes(40), "", "SQLite Database"),
        (b"-----BEGIN CERTIFICATE-----\n", "", "PEM Certificate"),
        (b"\x01\x02\x03\x04" * 50, ".dat", "Data File"),
        (b"\x01\x02\x03\x04" * 50, "", "Unknown binary (0x01020304)"),
    ],
)
def test_labels(data, ext, label):
    assert _detect_magic(data, ext) == label


def test_text_is_never_reported_as_unknown():
    for text in (b"var a = 1;", b"Dim x\nx = 1", b"SELECT 1;", b"key=value\n"):
        assert not _detect_magic(text).startswith("Unknown")
