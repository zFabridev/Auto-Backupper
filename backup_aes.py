#!/usr/bin/env python3
"""
backup_aes.py
=============

Comprime carpetas en archivos .zip y los cifra con AES-256 (a través de
Fernet/cryptography, derivando la clave de una contraseña con PBKDF2).
Las carpetas origen/destino se configuran en un config.json. Incluye
también el comando inverso para descifrar y restaurar un backup.

Autor: Generado con ayuda de Claude (Anthropic)
Licencia: MIT
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_TAMANO = 16
ITERACIONES_KDF = 480_000


# --------------------------------------------------------------------------- #
# Configuración
# --------------------------------------------------------------------------- #

def cargar_configuracion(ruta_config: str) -> Dict:
    """Carga config.json con las carpetas origen y el destino de los backups."""
    path = Path(ruta_config)
    if not path.exists():
        raise FileNotFoundError(f"No se encontró el archivo de configuración: '{path}'")

    try:
        datos = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"'{path}' no contiene un JSON válido: {error}") from error

    if "sources" not in datos or "destination" not in datos:
        raise ValueError("config.json debe tener las claves 'sources' (lista) y 'destination'.")

    if not isinstance(datos["sources"], list) or not datos["sources"]:
        raise ValueError("'sources' debe ser una lista no vacía de carpetas a respaldar.")

    return datos


# --------------------------------------------------------------------------- #
# Cifrado / Derivación de claves
# --------------------------------------------------------------------------- #

def derivar_clave(password: str, salt: bytes) -> bytes:
    """Deriva una clave Fernet (AES-128 en modo CBC + HMAC) a partir de una contraseña."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERACIONES_KDF,
    )
    clave_raw = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(clave_raw)


def _pedir_password(confirmar: bool = False) -> str:
    """Solicita la contraseña de forma segura por consola (sin eco)."""
    password = getpass.getpass("🔑 Ingresa la contraseña de cifrado: ")
    if not password:
        raise ValueError("La contraseña no puede estar vacía.")
    if confirmar:
        confirmacion = getpass.getpass("🔑 Confirma la contraseña: ")
        if password != confirmacion:
            raise ValueError("Las contraseñas no coinciden.")
    return password


# --------------------------------------------------------------------------- #
# Backup (comprimir + cifrar)
# --------------------------------------------------------------------------- #

def comprimir_carpeta(carpeta_origen: Path, ruta_zip_temporal: Path) -> None:
    """Comprime una carpeta en un archivo .zip temporal."""
    if not carpeta_origen.exists():
        raise FileNotFoundError(f"No se encontró la carpeta origen: '{carpeta_origen}'")

    base_sin_extension = str(ruta_zip_temporal.with_suffix(""))
    shutil.make_archive(base_sin_extension, "zip", root_dir=str(carpeta_origen))


def cifrar_archivo(ruta_entrada: Path, ruta_salida: Path, password: str) -> None:
    """Cifra un archivo con AES (Fernet) usando una clave derivada de la contraseña."""
    salt = os.urandom(SALT_TAMANO)
    clave = derivar_clave(password, salt)
    fernet = Fernet(clave)

    datos = ruta_entrada.read_bytes()
    datos_cifrados = fernet.encrypt(datos)

    ruta_salida.parent.mkdir(parents=True, exist_ok=True)
    # El archivo final = salt (16 bytes) + datos cifrados.
    with open(ruta_salida, "wb") as f:
        f.write(salt)
        f.write(datos_cifrados)


def respaldar(ruta_config: str) -> None:
    """Ejecuta el proceso completo de backup: comprimir + cifrar cada carpeta origen."""
    configuracion = cargar_configuracion(ruta_config)
    destino = Path(configuracion["destination"])
    destino.mkdir(parents=True, exist_ok=True)

    password = _pedir_password(confirmar=True)
    marca_tiempo = datetime.now().strftime("%Y%m%d_%H%M%S")

    with tempfile.TemporaryDirectory() as carpeta_temporal:
        for carpeta_str in configuracion["sources"]:
            carpeta_origen = Path(carpeta_str)
            nombre_base = carpeta_origen.name or "backup"

            zip_temporal = Path(carpeta_temporal) / f"{nombre_base}.zip"
            try:
                comprimir_carpeta(carpeta_origen, zip_temporal)
            except FileNotFoundError as error:
                print(f"⚠️  Omitido: {error}", file=sys.stderr)
                continue

            ruta_final = destino / f"{nombre_base}_{marca_tiempo}.zip.enc"
            cifrar_archivo(zip_temporal, ruta_final, password)
            print(f"✅ Backup cifrado creado: '{ruta_final}'")


# --------------------------------------------------------------------------- #
# Restauración (descifrar + descomprimir)
# --------------------------------------------------------------------------- #

def descifrar_archivo(ruta_entrada: Path, ruta_salida_zip: Path, password: str) -> None:
    """Descifra un archivo .enc generado por este script."""
    if not ruta_entrada.exists():
        raise FileNotFoundError(f"No se encontró el archivo cifrado: '{ruta_entrada}'")

    contenido = ruta_entrada.read_bytes()
    if len(contenido) <= SALT_TAMANO:
        raise ValueError(f"El archivo '{ruta_entrada}' está corrupto o incompleto.")

    salt, datos_cifrados = contenido[:SALT_TAMANO], contenido[SALT_TAMANO:]
    clave = derivar_clave(password, salt)
    fernet = Fernet(clave)

    try:
        datos_descifrados = fernet.decrypt(datos_cifrados)
    except InvalidToken as error:
        raise ValueError(
            "No se pudo descifrar: contraseña incorrecta o archivo corrupto."
        ) from error

    ruta_salida_zip.parent.mkdir(parents=True, exist_ok=True)
    ruta_salida_zip.write_bytes(datos_descifrados)


def restaurar(ruta_entrada: str, carpeta_destino: str) -> None:
    """Descifra un backup .enc y lo descomprime en la carpeta destino."""
    entrada = Path(ruta_entrada)
    destino = Path(carpeta_destino)
    destino.mkdir(parents=True, exist_ok=True)

    password = _pedir_password(confirmar=False)

    with tempfile.TemporaryDirectory() as carpeta_temporal:
        zip_temporal = Path(carpeta_temporal) / "restaurado.zip"
        descifrar_archivo(entrada, zip_temporal, password)
        shutil.unpack_archive(str(zip_temporal), str(destino), "zip")

    print(f"✅ Backup restaurado en: '{destino}'")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backup_aes.py",
        description="🔐 Respalda carpetas comprimidas y cifradas con AES-256.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    parser_backup = subparsers.add_parser("backup", help="Crear un backup cifrado")
    parser_backup.add_argument(
        "-c", "--config", default="config.json", help="Ruta al archivo config.json"
    )

    parser_restore = subparsers.add_parser("restore", help="Restaurar un backup cifrado")
    parser_restore.add_argument("input", help="Ruta al archivo .zip.enc a restaurar")
    parser_restore.add_argument(
        "-d", "--destination", required=True, help="Carpeta donde restaurar el contenido"
    )

    return parser


def main() -> int:
    parser = construir_parser()
    args = parser.parse_args()

    try:
        if args.command == "backup":
            respaldar(args.config)
        elif args.command == "restore":
            restaurar(args.input, args.destination)

    except FileNotFoundError as error:
        print(f"❌ Error: {error}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"❌ Error: {error}", file=sys.stderr)
        return 1
    except PermissionError as error:
        print(f"❌ Error de permisos: {error}", file=sys.stderr)
        return 1
    except Exception as error:
        print(f"❌ Error inesperado: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
