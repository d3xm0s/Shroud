# Shroud

Shellcode crypter and loader generator. Takes raw shellcode, encrypts it
(AES-256-CBC or rolling XOR) and emits a ready-to-compile C loader for
Windows targets.

[Русская версия ниже](#shroud-русская-версия)

## What it does

- Reads raw shellcode (e.g. `msfvenom -f raw` output).
- Encrypts it with a fresh random key on every run:
  - **AES-256-CBC** - the loader decrypts via Windows CNG (`bcrypt`), nothing
    extra to ship.
  - **Rolling XOR** - 256-byte keystream mixed with position; the loader is a
    three-line loop, tiny footprint.
- Emits a C loader: `VirtualAlloc` -> decrypt -> `VirtualProtect` -> execute.
- Optional `--evade` sandbox checks: boot uptime, CPU count, RAM size.
- Or `-f bin` for a raw encrypted blob plus a sidecar key file, when you ship
  your own loader.

## Build

```bash
cmake -B build && cmake --build build
```

Requires OpenSSL dev headers (`libssl-dev` on Debian/Ubuntu/Kali).

## Usage

```bash
# AES loader with sandbox checks
./build/shroud -i shellcode.bin -o loader.c -e

# XOR loader
./build/shroud -i shellcode.bin -m xor -o loader.c

# raw blob + key file (bring your own loader)
./build/shroud -i shellcode.bin -f bin -o enc.bin
```

Cross-compile the loader:

```bash
x86_64-w64-mingw32-gcc loader.c -o loader.exe -lbcrypt -s   # AES
x86_64-w64-mingw32-gcc loader.c -o loader.exe -s            # XOR
```

## Legal

For authorized red team work, malware research and detection engineering.
You are responsible for how you use the output. Do not upload generated
loaders to multi-scanner services if you care about the operation.

## License

MIT. Copyright (c) 2026 d3xm0s.

---

# Shroud (русская версия)

Криптор шеллкода и генератор лоадеров. Берёт сырой шеллкод, шифрует
(AES-256-CBC или rolling XOR) и выдаёт готовый к компиляции C-лоадер под
Windows.

## Что умеет

- Читает сырой шеллкод (например, вывод `msfvenom -f raw`).
- Шифрует свежим случайным ключом при каждом запуске:
  - **AES-256-CBC** - лоадер расшифровывает через Windows CNG (`bcrypt`).
  - **Rolling XOR** - 256-байтовый поток ключа с перемешиванием по позиции;
    лоадер - цикл в три строки.
- Генерирует C-лоадер: `VirtualAlloc` -> расшифровка -> `VirtualProtect` ->
  выполнение.
- Опциональные анти-песочница проверки по флагу `--evade`: аптайм, число CPU,
  объём RAM.
- Или `-f bin` для сырого шифроблоба с key-файлом, если лоадер свой.

## Сборка

```bash
cmake -B build && cmake --build build
```

Нужны dev-заголовки OpenSSL (`libssl-dev`).

## Использование

```bash
./build/shroud -i shellcode.bin -o loader.c -e     # AES + анти-песочница
./build/shroud -i shellcode.bin -m xor -o loader.c # XOR
./build/shroud -i shellcode.bin -f bin -o enc.bin  # блоб + ключ
```

Кросс-компиляция лоадера:

```bash
x86_64-w64-mingw32-gcc loader.c -o loader.exe -lbcrypt -s   # AES
x86_64-w64-mingw32-gcc loader.c -o loader.exe -s            # XOR
```

## Юридическое

Только для авторизованных red team операций, исследования малвари и
detection engineering. Ответственность за использование - на вас. Не
загружайте сгенерированные лоадеры в мультисканеры, если дорожите операцией.

## License

MIT. Copyright (c) 2026 d3xm0s.
