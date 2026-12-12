# Quietly-crypt v1.0

A simple desktop utility in Python for encrypting and decrypting files using two passphrases. Built for personal use when carrying data on flash drives or external disks.

Lock encrypts selected files or entire folders and removes the originals. Unlock decrypts files back and restores the folder structure, adding a Restored_ prefix if a file already exists. Raw opens encrypted images up to 80 MB each in a built-in viewer straight from memory without saving them to disk.

The program requires both passphrases, alpha and beta, and keeps leading and trailing spaces as part of the password. It derives a session key with Scrypt, generates per-file keys using HKDF-SHA256, and encrypts metadata and data in 1 MB chunks with AES-256-GCM. Files are written to a temporary .part file first and replaced atomically when finished.

There is no password recovery, so losing either passphrase means the files cannot be decrypted. This is a personal project without a third-party security audit, so always keep backups of important files.

To run the utility, install customtkinter, cryptography, and pillow via pip and start quietly-crypt.py with Python.

## Supported formats

Lock and Unlock accept any file type and extension because data is encrypted as raw bytes. Internally, the app categorizes file extensions into five groups: images (IMG: JPG, JPEG, PNG, BMP, GIF, WEBP, HEIC, TIFF), videos (VID: MP4, MKV, MOV, AVI, WMV, WEBM, M4V), audio (AUD: MP3, WAV, FLAC, AAC, OGG, M4A), documents and text or code files (DOC: TXT, MD, LOG, DOC, DOCX, PDF, RTF, CSV, JSON, PY), and general binary or other files (BIN for everything else).

The built-in Raw viewer is designed for image files up to 80 MB each and loads them directly in memory via Pillow for formats that Pillow can decode in that environment.
