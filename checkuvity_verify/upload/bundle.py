"""Open an uploaded zip and pick out the three files a bundle must hold."""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from typing import Dict


def extract_zip(zip_path: str) -> Dict:
    """Unzip into a temp folder and return the file, its .sig and the .pem key.

    Returns file_content, file_name, sig_content, sig_name, public_key and temp_dir
    (the caller removes temp_dir with cleanup_temp_dir). The first .pem is the key,
    the first .sig is the signature and the first other file is the one being checked.
    """
    temp_dir = tempfile.mkdtemp()

    try:
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            zip_ref.extractall(temp_dir)

        file_content = file_name = sig_content = sig_name = public_key = None

        for root, _dirs, files in os.walk(temp_dir):
            for file in files:
                file_path = os.path.join(root, file)
                file_lower = file.lower()

                if file_lower == "public_key.pem" or file_lower.endswith(".pem"):
                    if public_key is None:
                        with open(file_path, "rb") as f:
                            public_key = f.read()
                elif file_lower.endswith(".sig"):
                    if sig_content is None:
                        sig_name = file
                        with open(file_path, "rb") as f:
                            sig_content = f.read()
                elif file_content is None:
                    file_name = file
                    with open(file_path, "rb") as f:
                        file_content = f.read()

        if file_content is None:
            raise ValueError("Original file not found in zip")
        if sig_content is None:
            raise ValueError("Signature file (.sig) not found in zip")
        if public_key is None:
            raise ValueError("Public key (public_key.pem) not found in zip")

        return {
            "file_content": file_content,
            "file_name": file_name,
            "sig_content": sig_content,
            "sig_name": sig_name,
            "public_key": public_key,
            "temp_dir": temp_dir,
        }
    except Exception:
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
        raise


def cleanup_temp_dir(temp_dir: str) -> None:
    try:
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
    except Exception:
        pass


__all__ = ["extract_zip", "cleanup_temp_dir"]
