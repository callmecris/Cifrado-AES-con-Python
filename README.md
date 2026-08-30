# Cifrado de archivos con AES-256 (GCM)

Script en Python para cifrar y descifrar archivos usando **AES-256 en modo GCM** con `PyCryptodome`.

## Requisitos

Tener instalada la librería `pycryptodome`:

```bash
pip install pycryptodome
```

_(Recomendado usar un entorno virtual)_:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

### Cifrar

```bash
python main.py encrypt input/archivo.txt output/archivo.enc
```

_(O pasando el password directo por flag)_:

```bash
python main.py encrypt input/archivo.txt output/archivo.enc -p "mi_password"
```

### Descifrar

```bash
python main.py decrypt output/archivo.enc output/archivo_recuperado.txt
```
