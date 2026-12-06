# -*- coding: utf-8 -*-
"""
SecureStego Core Engine v3.2
Multi-layer cryptographic steganography (AES-256-GCM + ChaCha20-Poly1305)
with Argon2id key derivation, HKDF subkeys, HMAC-SHA256 envelope,
and Feistel-network LSB dispersion.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import lzma
import secrets
import struct
import time
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

import numpy as np
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from PIL import Image

Image.MAX_IMAGE_PIXELS = 500_000_000  # 500 MP


class SecureMemory:
    """Helper for wiping sensitive bytes from memory."""

    @staticmethod
    def wipe(buf: bytearray) -> None:
        for i in range(len(buf)):
            buf[i] = 0


class FastCSPRNG:
    """HMAC-SHA256-based CSPRNG with 4KB block buffering."""

    def __init__(self, seed: bytes):
        self._key = hashlib.sha256(seed).digest()
        self._counter = 0
        self._buf = b""
        self._pos = 0

    def _refill(self) -> None:
        counter_bytes = struct.pack(">Q", self._counter)
        extended = bytearray()
        for i in range(128):
            extended += hmac.new(
                self._key,
                counter_bytes + struct.pack(">I", i),
                hashlib.sha256,
            ).digest()
        self._counter += 1
        self._key = hmac.new(self._key, counter_bytes, hashlib.sha256).digest()
        self._buf = bytes(extended)
        self._pos = 0

    def get_bytes(self, n: int) -> bytes:
        while len(self._buf) - self._pos < n:
            self._refill()
        out = self._buf[self._pos : self._pos + n]
        self._pos += n
        return out

    def get_uint32_array(self, count: int) -> np.ndarray:
        raw = self.get_bytes(count * 4)
        return np.frombuffer(raw, dtype=">u4").astype(np.uint64)


class KeyDerivation:
    """Argon2id (128MB) + HKDF-SHA256 for subkey separation."""

    ARGON2_TIME = 4
    ARGON2_MEM = 131072  # 128 MB
    ARGON2_PAR = 4
    ARGON2_HASH_LEN = 32

    @staticmethod
    def master_key(passphrase: bytes, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=passphrase,
            salt=salt,
            time_cost=KeyDerivation.ARGON2_TIME,
            memory_cost=KeyDerivation.ARGON2_MEM,
            parallelism=KeyDerivation.ARGON2_PAR,
            hash_len=KeyDerivation.ARGON2_HASH_LEN,
            type=Type.ID,
        )

    @staticmethod
    def subkey(master: bytes, info: str, length: int = 32) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=b"SecureStego-v3-HKDF",
            info=info.encode("utf-8"),
        )
        return hkdf.derive(master)


class LayerOrderDeriver:
    """Deterministically derives crypto layer order, salts, and nonces from master key."""

    ORDER_INFO = b"SecureStego-v3-layer-order"
    SALT_INFO = b"SecureStego-v3-layer-salt"

    @classmethod
    def derive_order(cls, master: bytes, pool: List[str]) -> List[str]:
        if not pool:
            raise ValueError("الگوریتمی انتخاب نشده است.")
        seed = cls._derive_seed(master, cls.ORDER_INFO)
        items = list(pool)
        rng = FastCSPRNG(seed)
        for i in range(len(items) - 1, 0, -1):
            j = int(rng.get_uint32_array(1)[0]) % (i + 1)
            items[i], items[j] = items[j], items[i]
        return items

    @classmethod
    def derive_layer_salt(cls, master: bytes, layer_index: int) -> bytes:
        seed = cls._derive_seed(master, cls.SALT_INFO + struct.pack(">I", layer_index))
        return seed[:16]

    @classmethod
    def derive_layer_nonce(
        cls, master: bytes, layer_index: int, session_rand: bytes
    ) -> bytes:
        seed = cls._derive_seed(
            master,
            b"SecureStego-v3-layer-nonce"
            + struct.pack(">I", layer_index)
            + session_rand,
        )
        return seed[:12]

    @staticmethod
    def _derive_seed(master: bytes, info: bytes) -> bytes:
        return hmac.new(master, info, hashlib.sha256).digest()


class CryptoEngine:
    """Multi-layer AEAD encryption/decryption with LZMA compression and HMAC envelope."""

    SUPPORTED = ("AES256", "CHACHA20")
    MAX_LAYERS = 8
    ENVELOPE_SIZE = 16 + 16 + 1 + 32  # 65 bytes

    @classmethod
    def encrypt(
        cls,
        raw: bytes,
        data_type: str,
        ext: str,
        passphrase: bytes,
        pool: List[str],
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> bytes:
        cls._validate_pool(pool)

        def report(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)

        report(5, "فشرده‌سازی داده با الگوریتم LZMA...")
        compressed = lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME)
        inner = cls._build_inner(data_type, ext, compressed)

        report(15, "تولید کلید اصلی با Argon2id (128MB)...")
        master_salt = secrets.token_bytes(16)
        session_rand = secrets.token_bytes(16)
        master = KeyDerivation.master_key(passphrase, master_salt)

        report(35, "مشتق‌سازی ترتیب لایه‌های رمزنگاری...")
        ordered = LayerOrderDeriver.derive_order(master, pool)

        current = inner
        n_layers = len(ordered)
        for idx, algo in enumerate(ordered):
            pct = 40 + int((idx / n_layers) * 40)
            report(pct, f"رمزنگاری لایه {idx + 1} از {n_layers} ({algo})...")
            layer_salt = LayerOrderDeriver.derive_layer_salt(master, idx)
            layer_nonce = LayerOrderDeriver.derive_layer_nonce(
                master, idx, session_rand
            )
            key = KeyDerivation.subkey(
                master, f"layer-{idx}-{algo}-{layer_salt.hex()}", 32
            )
            aead = AESGCM(key) if algo == "AES256" else ChaCha20Poly1305(key)
            current = aead.encrypt(layer_nonce, current, None)

        report(85, "ساخت پاکت امنیتی و امضای HMAC...")
        env = bytearray()
        env += master_salt
        env += session_rand
        env.append(len(ordered))

        mac_key = KeyDerivation.subkey(master, "envelope-mac", 32)
        env_mac = hmac.new(mac_key, bytes(env), hashlib.sha256).digest()

        report(90, "رمزنگاری لایه‌ای کامل شد.")
        return bytes(env) + env_mac + current

    @classmethod
    def decrypt(
        cls,
        payload: bytes,
        passphrase: bytes,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> Tuple[bytes, str, str]:
        def report(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)

        if len(payload) < cls.ENVELOPE_SIZE:
            raise ValueError("داده استخراج‌شده نامعتبر است.")

        env = payload[:33]
        env_mac = payload[33:65]
        ciphertext = payload[65:]

        master_salt = env[:16]
        session_rand = env[16:32]
        layer_count = env[32]

        if layer_count < 1 or layer_count > cls.MAX_LAYERS:
            raise ValueError("رمز عبور اشتباه است یا داده نامعتبر می‌باشد.")

        report(10, "مشتق‌سازی کلید اصلی با Argon2id...")
        master = KeyDerivation.master_key(passphrase, master_salt)

        report(40, "بررسی اصالت و یکپارچگی پاکت (HMAC)...")
        mac_key = KeyDerivation.subkey(master, "envelope-mac", 32)
        expected = hmac.new(mac_key, env, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, env_mac):
            raise ValueError("رمز عبور اشتباه است یا تصویر دستکاری شده است.")

        candidates = cls._candidate_pipelines(layer_count)
        last_error = None

        for ci, candidate in enumerate(candidates):
            pct = 50 + int((ci / max(len(candidates), 1)) * 40)
            report(pct, "رمزگشایی لایه‌های امنیتی...")
            ordered = LayerOrderDeriver.derive_order(master, candidate)
            try:
                result = cls._try_decrypt(master, session_rand, ordered, ciphertext)
                report(95, "رمزگشایی و بازگشایی داده با موفقیت انجام شد.")
                return cls._parse_inner(result)
            except Exception as e:
                last_error = e
                continue

        raise ValueError(
            "رمز عبور اشتباه است یا داده دستکاری شده است."
        ) from last_error

    @classmethod
    def _try_decrypt(
        cls, master: bytes, session_rand: bytes, ordered: List[str], ciphertext: bytes
    ) -> bytes:
        current = ciphertext
        for idx in range(len(ordered) - 1, -1, -1):
            algo = ordered[idx]
            layer_salt = LayerOrderDeriver.derive_layer_salt(master, idx)
            layer_nonce = LayerOrderDeriver.derive_layer_nonce(
                master, idx, session_rand
            )
            key = KeyDerivation.subkey(
                master, f"layer-{idx}-{algo}-{layer_salt.hex()}", 32
            )
            aead = AESGCM(key) if algo == "AES256" else ChaCha20Poly1305(key)
            current = aead.decrypt(layer_nonce, current, None)
        return current

    @classmethod
    def _candidate_pipelines(cls, layer_count: int) -> List[List[str]]:
        from itertools import combinations, permutations

        seen = set()
        result = []
        for combo in combinations(cls.SUPPORTED, layer_count):
            for perm in permutations(combo):
                if perm not in seen:
                    seen.add(perm)
                    result.append(list(perm))
        return result

    @classmethod
    def _build_inner(cls, data_type: str, ext: str, compressed: bytes) -> bytes:
        h = bytearray()
        h.append(0x03)
        h.append(0x01 if data_type == "file" else 0x00)
        ext_bytes = ext.encode("utf-8")[:32]
        h.append(len(ext_bytes))
        h += ext_bytes
        h += compressed
        return bytes(h)

    @classmethod
    def _parse_inner(cls, inner: bytes) -> Tuple[bytes, str, str]:
        if len(inner) < 3:
            raise ValueError("Inner data too short.")
        if inner[0] != 0x03:
            raise ValueError("Inner version mismatch.")
        dtype = inner[1]
        extlen = inner[2]
        if len(inner) < 3 + extlen:
            raise ValueError("Inner header truncated.")
        ext = inner[3 : 3 + extlen].decode("utf-8", errors="replace")
        compressed = inner[3 + extlen :]
        raw = lzma.decompress(compressed)
        return raw, ("file" if dtype == 0x01 else "text"), ext

    @classmethod
    def _validate_pool(cls, pool: List[str]) -> None:
        if not pool:
            raise ValueError("حداقل یک الگوریتم رمزنگاری لازم است.")
        if len(pool) > cls.MAX_LAYERS:
            raise ValueError(f"حداکثر {cls.MAX_LAYERS} لایه مجاز است.")
        for a in pool:
            if a not in cls.SUPPORTED:
                raise ValueError(f"الگوریتم ناشناخته: {a}")


class FastStegoEngine:
    """Vectorized Feistel-network LSB steganography engine."""

    @staticmethod
    def _derive_seed(passphrase: bytes) -> bytes:
        return hashlib.sha256(b"stego-seed-v3.1.2" + passphrase).digest()

    @staticmethod
    def _derive_round_keys(seed: bytes, n_rounds: int = 4) -> List[int]:
        keys = []
        for r in range(n_rounds):
            h = hashlib.sha256(
                seed + b"feistel-round-" + struct.pack(">I", r)
            ).digest()
            keys.append(struct.unpack(">I", h[:4])[0])
        return keys

    @staticmethod
    def _vec_round(x: np.ndarray, key: int) -> np.ndarray:
        u = x.astype(np.uint64)
        u = u ^ np.uint64(key & 0xFFFFFFFF)
        u = (u ^ (u >> np.uint64(16))) & np.uint64(0xFFFFFFFF)
        u = (u * np.uint64(0x7FEB352D)) & np.uint64(0xFFFFFFFF)
        u = (u ^ (u >> np.uint64(15))) & np.uint64(0xFFFFFFFF)
        u = (u * np.uint64(0x846CA68B)) & np.uint64(0xFFFFFFFF)
        u = u ^ (u >> np.uint64(16))
        return u.astype(np.uint32)

    @classmethod
    def _feistel_encrypt_batch(
        cls,
        xs: np.ndarray,
        round_keys: List[int],
        half_bits: int,
        half_mask: int,
    ) -> np.ndarray:
        half_mask_u32 = np.uint32(half_mask)
        L = (xs >> np.uint32(half_bits)) & half_mask_u32
        R = xs & half_mask_u32

        for k in round_keys:
            f = cls._vec_round(R, k) & half_mask_u32
            L, R = R, L ^ f

        return ((L.astype(np.uint64) << half_bits) | R.astype(np.uint64)).astype(
            np.uint32
        )

    @classmethod
    def _generate_positions(
        cls,
        total_pixels: int,
        num_positions: int,
        passphrase: bytes,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> np.ndarray:
        if num_positions <= 0:
            return np.empty(0, dtype=np.int64)
        if num_positions > total_pixels:
            raise ValueError(
                f"درخواست {num_positions} موقعیت از {total_pixels} پیکسل ناممکن است."
            )

        seed = cls._derive_seed(passphrase)
        round_keys = cls._derive_round_keys(seed, n_rounds=4)

        bits = max(2, (total_pixels - 1).bit_length())
        if bits % 2 == 1:
            bits += 1
        half_bits = bits // 2
        half_mask = (1 << half_bits) - 1
        domain_size = 1 << bits

        positions = np.empty(num_positions, dtype=np.int64)
        count = 0
        start = 0
        BATCH = 1 << 22

        while count < num_positions and start < domain_size:
            end = min(start + BATCH, domain_size)
            xs = np.arange(start, end, dtype=np.uint32)
            ys = cls._feistel_encrypt_batch(xs, round_keys, half_bits, half_mask)

            valid_mask = (
                ys < np.uint32(total_pixels)
                if total_pixels < 0xFFFFFFFF
                else np.ones(len(ys), dtype=bool)
            )
            valid_ys = ys[valid_mask].astype(np.int64)

            need = num_positions - count
            take = min(len(valid_ys), need)
            if take > 0:
                positions[count : count + take] = valid_ys[:take]
                count += take

            start = end

            if progress_cb:
                pct = min(99, int(100 * count / num_positions))
                progress_cb(pct, f"پراکنده‌سازی Feistel: {count:,} / {num_positions:,} بیت")

        if count < num_positions:
            raise ValueError(f"ناتوان در تولید موقعیت کافی: {count}/{num_positions}.")

        if progress_cb:
            progress_cb(100, "تولید موقعیت‌های پیکسلی کامل شد.")

        return positions

    @staticmethod
    def _bytes_to_bits(data: bytes) -> np.ndarray:
        arr = np.frombuffer(data, dtype=np.uint8)
        return np.unpackbits(arr)

    @staticmethod
    def _bits_to_bytes(bits: np.ndarray) -> bytes:
        if len(bits) % 8 != 0:
            bits = bits[: len(bits) - (len(bits) % 8)]
        return np.packbits(bits).tobytes()

    @classmethod
    def inspect_image_bytes(cls, image_bytes: bytes) -> Dict[str, object]:
        with Image.open(io.BytesIO(image_bytes)) as img:
            w, h = img.size
            fmt = img.format or "UNKNOWN"
            mode = img.mode
        total_channels = w * h * 3
        max_payload_bytes = max(0, (total_channels // 8) - 4 - CryptoEngine.ENVELOPE_SIZE - 32)
        return {
            "width": w,
            "height": h,
            "format": fmt,
            "mode": mode,
            "megapixels": round((w * h) / 1_000_000, 2),
            "total_channels": total_channels,
            "max_bytes": max_payload_bytes,
            "max_kb": round(max_payload_bytes / 1024, 1),
            "max_mb": round(max_payload_bytes / (1024 * 1024), 2),
        }

    @classmethod
    def embed_bytes(
        cls,
        carrier_bytes: bytes,
        payload: bytes,
        passphrase: bytes,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> bytes:
        def report(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)

        report(0, "بارگذاری تصویر پایه...")
        img = Image.open(io.BytesIO(carrier_bytes)).convert("RGB")
        arr = np.array(img, dtype=np.uint8)
        flat = arr.reshape(-1)
        total_pixels = flat.size

        report(5, "آماده‌سازی بایت‌های رمزنگاری‌شده...")
        full_payload = struct.pack(">I", len(payload)) + payload
        payload_bits = cls._bytes_to_bits(full_payload)
        total_bits = len(payload_bits)

        if total_bits > total_pixels:
            max_kb = total_pixels / 8 / 1024
            need_kb = total_bits / 8 / 1024
            raise ValueError(
                f"ظرفیت تصویر کافی نیست! ظرفیت تصویر: {max_kb:.1f} KB — حجم مورد نیاز: {need_kb:.1f} KB"
            )

        def pos_progress(pct: int, msg: str) -> None:
            report(5 + int(pct * 0.55), msg)

        positions = cls._generate_positions(
            total_pixels, total_bits, passphrase, progress_cb=pos_progress
        )

        report(65, "جاسازی امن بیت‌ها در پیکسل‌های تصویر...")
        flat[positions] = (flat[positions] & 0xFE) | payload_bits

        report(85, "ساخت خروجی PNG بدون افت کیفیت...")
        encoded = Image.fromarray(arr, mode="RGB")
        out_buf = io.BytesIO()
        encoded.save(out_buf, format="PNG", compress_level=6)

        report(100, "تصویر استگانوگرافی با موفقیت ساخته شد.")
        return out_buf.getvalue()

    @classmethod
    def extract_bytes(
        cls,
        image_bytes: bytes,
        passphrase: bytes,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> bytes:
        def report(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)

        report(0, "بارگذاری تصویر...")
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        arr = np.array(img, dtype=np.uint8)
        flat = arr.reshape(-1)
        total_pixels = flat.size

        if total_pixels < 32:
            raise ValueError("تصویر نامعتبر است.")

        report(10, "خواندن طول داده پنهان‌شده...")
        first_positions = cls._generate_positions(total_pixels, 32, passphrase)
        length_bits = (flat[first_positions] & 0x01).astype(np.uint8)
        length_bytes = cls._bits_to_bytes(length_bits)
        payload_len = struct.unpack(">I", length_bytes)[0]

        if payload_len <= 0 or payload_len > total_pixels // 8:
            raise ValueError("رمز عبور اشتباه است یا داده‌ای در این تصویر پنهان نشده.")

        total_bits_needed = 32 + payload_len * 8
        if total_bits_needed > total_pixels:
            raise ValueError("طول داده استخراج‌شده معتبر نیست.")

        def pos_progress(pct: int, msg: str) -> None:
            report(10 + int(pct * 0.60), msg)

        report(15, "بازتولید موقعیت‌های Feistel...")
        all_positions = cls._generate_positions(
            total_pixels, total_bits_needed, passphrase, progress_cb=pos_progress
        )

        report(75, "استخراج بیت‌ها از پیکسل‌ها...")
        data_bits = (flat[all_positions[32:]] & 0x01).astype(np.uint8)
        payload = cls._bits_to_bytes(data_bits)

        report(100, "استخراج با موفقیت کامل شد.")
        return payload[:payload_len]


@dataclass
class RateLimiter:
    """Rate limiter with lockout after N failed extraction attempts."""

    max_attempts: int = 5
    lock_seconds: int = 60
    _attempts: int = field(default=0, init=False)
    _locked_until: float = field(default=0.0, init=False)

    def check(self) -> None:
        now = time.time()
        if now < self._locked_until:
            remaining = int(self._locked_until - now)
            raise ValueError(
                f"تعداد تلاش‌های ناموفق بیش از حد مجاز است. {remaining} ثانیه صبر کنید."
            )
        if now > self._locked_until and self._attempts >= self.max_attempts:
            self._attempts = 0

    def success(self) -> None:
        self._attempts = 0

    def fail(self) -> None:
        self._attempts += 1
        if self._attempts >= self.max_attempts:
            self._locked_until = time.time() + self.lock_seconds

    def status(self) -> Dict[str, object]:
        now = time.time()
        locked = now < self._locked_until
        remaining = max(0, int(self._locked_until - now)) if locked else 0
        return {
            "attempts": self._attempts,
            "max_attempts": self.max_attempts,
            "locked": locked,
            "remaining_seconds": remaining,
        }


def pack_files_to_zip(files: List[Tuple[str, bytes]]) -> bytes:
    """Pack multiple files into an in-memory ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        used_names = set()
        for name, content in files:
            safe_name = name.replace("\\", "/").split("/")[-1] or "file.bin"
            candidate = safe_name
            idx = 1
            while candidate in used_names:
                stem, dot, ext = safe_name.rpartition(".")
                candidate = f"{stem}_{idx}.{ext}" if dot else f"{safe_name}_{idx}"
                idx += 1
            used_names.add(candidate)
            zf.writestr(candidate, content)
    return buf.getvalue()


def inspect_zip_bytes(data: bytes) -> List[Dict[str, object]]:
    """Return file listing for an extracted ZIP archive."""
    items = []
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        for info in zf.infolist():
            items.append({"name": info.filename, "size": info.file_size})
    return items
