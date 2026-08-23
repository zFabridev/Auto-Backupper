# 🔐 Backup AES — Auto-Backupper con Cifrado

Comprime carpetas importantes en `.zip` y las cifra con **AES-256**
(vía `cryptography`/Fernet, con clave derivada por PBKDF2) antes de
guardarlas en tu directorio de respaldo.

---

## ✨ Características

- 🗜️ Comprime carpetas completas en `.zip`.
- 🔒 Cifra el resultado con **AES-256** usando una contraseña que tú eliges
  (nunca se guarda en disco).
- 📄 Carpetas origen/destino configurables desde `config.json`.
- ♻️ Comando `restore` para descifrar y descomprimir un backup.
- 🛡️ Manejo de errores: contraseñas incorrectas, archivos corruptos,
  carpetas inexistentes.

---

## 📦 Requisitos

- Python 3.8+
- `cryptography>=42.0.0`

---

## 🚀 Instalación

```bash
cd p05-backup-aes
python3 -m venv venv
source venv/bin/activate     # En Windows: venv\Scripts\activate
pip install -r requirements.txt
```

---

## 🖥️ Uso

### 1. Configura `config.json`

```json
{
  "sources": ["/ruta/a/carpeta1", "/ruta/a/carpeta2"],
  "destination": "/ruta/donde/guardar/los/backups"
}
```

### 2. Crear un backup

```bash
python backup_aes.py backup -c config.json
```

Se te pedirá una contraseña (dos veces, para confirmarla). El resultado
serán archivos `.zip.enc` con marca de tiempo, ej:
`mi-app_20260822_101530.zip.enc`.

### 3. Restaurar un backup

```bash
python backup_aes.py restore Backups/mi-app_20260822_101530.zip.enc -d ./restaurado
```

Se te pedirá la contraseña usada al crear el backup.

### Ver ayuda

```bash
python backup_aes.py --help
python backup_aes.py backup --help
python backup_aes.py restore --help
```

---

## ⚠️ Manejo de errores

- ❌ Carpeta origen inexistente (se omite y continúa con las demás).
- ❌ `config.json` inválido o incompleto.
- ❌ Contraseña incorrecta al restaurar (detectado por Fernet).
- ❌ Archivo cifrado corrupto o incompleto.

---

## 🗂️ Estructura

```
p05-backup-aes/
├── backup_aes.py
├── config.json
├── requirements.txt
└── README.md
```

## 📝 Licencia

MIT Fabri dev
