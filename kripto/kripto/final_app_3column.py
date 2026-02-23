#!/usr/bin/env python3
"""
final_app_3column_fixed_corrected.py
Perbaikan untuk GUI 3-kolom enkripsi/dekripsi (CAST-128).
- Penambahan Fitur: Input Kunci AE Modifikasi Manual (HEX) untuk pengujian AE kustom.
- Perubahan utama: PSNR sekarang mengembalikan Infinity (float('inf')) bila MSE = 0,
  dan GUI menampilkan "∞" untuk nilai PSNR tak terhingga.
"""

import os
import math
import threading
import numpy as np
import cv2
import shutil
import random
from PIL import Image, ImageTk
from Crypto.Cipher import CAST
from Crypto.Random import get_random_bytes
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from io import BytesIO
import time
from typing import Dict, Any, Tuple
from cast_key_manager import (
    CAST_SALT,
    PBKDF2_ITERS as CAST_PBKDF2_ITTERS,
    KEY_LEN_BYTES,
    get_main_key,
    flip_one_bit,
)

# Konfigurasi dasar
SALT = CAST_SALT
PBKDF2_ITERS = CAST_PBKDF2_ITTERS
KEY_LEN = KEY_LEN_BYTES # 128 bits
MAX_PSNR_DB = 99.99 # Tetap ada sebagai fallback, namun computation returns inf for perfect match

# ---------------- Utility & Metrik ----------------

def read_image_cv(path: str) -> np.ndarray:
    """Baca gambar memakai OpenCV; raise ValueError bila gagal."""
    img = cv2.imread(path, cv2.IMREAD_COLOR)
    if img is None:
        # Coba cara alternatif untuk menghindari masalah path unicode/spasi
        try:
            arr = np.fromfile(path, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        except Exception:
            img = None
    if img is None:
        raise ValueError(f"OpenCV gagal memuat file: {os.path.basename(path)}")
    return img

def cv2_to_pil(bgr) -> Image.Image:
    """Mengubah array BGR (OpenCV) ke objek PIL (RGB)"""
    return Image.fromarray(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB))


def pil_to_tk_image(pil) -> ImageTk.PhotoImage:
    """Mengubah objek PIL menjadi format yang dapat ditampilkan Tkinter"""
    # Menggunakan thumbnail untuk efisiensi jika gambar besar
    # Resizing untuk kolom preview
    pil_resized = pil.resize((180, 135), Image.Resampling.LANCZOS)
    return ImageTk.PhotoImage(pil_resized)

def _calculate_entropy(img_flat) -> float:
    """Hitung entropi gambar dari array piksel datar."""
    hist, _ = np.histogram(img_flat, bins=256, range=[0, 256])
    probabilities = hist / img_flat.size
    probabilities = probabilities[probabilities > 0]
    # Menggunakan np.log2 untuk entropi yang umum digunakan
    entropy_val = -np.sum(probabilities * np.log2(probabilities))
    return float(entropy_val)

def human_size(num, suffix='B') -> str:
    """Konversi ukuran file (bytes) menjadi format Kilo, Mega, Giga, dll."""
    for unit in ['', 'K', 'M', 'G', 'T', 'P', 'E', 'Z']:
        if abs(num) < 1024.0:
            return f"{num:3.2f} {unit}{suffix}"
        num /= 1024.0
    return f"{num:.2f} Y{suffix}"

def derive_key(password: str) -> bytes:
    """Deterministik: PBKDF2-HMAC-SHA256 16-byte dari password utama."""
    return get_main_key(password)

def derive_ae_key(base_key: bytes) -> bytes:
    """Menghasilkan kunci AE dengan membalik tepat 1 bit secara deterministik."""
    if len(base_key) == 0:
        return base_key
    return flip_one_bit(base_key)

def pad8(data: bytes) -> bytes:
    """Padding PKCS#7 untuk block size 8 (CAST-128)"""
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len]) * pad_len


def unpad8(data: bytes) -> bytes:
    """Menghapus padding PKCS#7 untuk block size 8"""
    if not data:
        return data
    
    pad_len = data[-1]
    if 1 <= pad_len <= 8 and len(data) >= pad_len and all(b == pad_len for b in data[-pad_len:]):
        return data[:-pad_len]
    # Return data asli jika padding tidak valid, penting untuk debugging/error dekripsi
    raise ValueError("Invalid padding detected or data length mismatch during unpad.")


def compute_psnr(mse: float, max_val: float = 255.0) -> float:
    """Hitung PSNR. Bila MSE mendekati 0, kembalikan infinity (float('inf'))."""
    EPS = 1e-10 # Ambang batas yang sangat kecil
    if mse < EPS:
        return float('inf')
    return 10.0 * math.log10((max_val * max_val) / mse)

def _calculate_mse(img1: np.ndarray, img2: np.ndarray) -> float:
    """Menghitung Mean Squared Error (MSE) antara dua gambar."""
    img1, img2 = _ensure_same_size(img1, img2)
    # Penting: ubah ke float sebelum pengurangan untuk menghindari overflow/underflow
    diff = (img1.astype(np.float32) - img2.astype(np.float32))
    mse_val = np.mean(diff ** 2)
    return float(mse_val)

def _ensure_same_size(img1: np.ndarray, img2: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Mengubah ukuran img2 agar sama dengan img1 (jika perlu) untuk perbandingan metrik."""
    if img1.shape == img2.shape:
        return img1, img2
    
    # Jika salah satu array 1D (misal dari AE test), ambil ukuran minimum yang sama
    if img1.ndim == 1 or img2.ndim == 1:
        min_size = min(img1.size, img2.size)
        return img1[:min_size], img2[:min_size]

    # Logika resize/pad untuk array multi-dimensi (gambar)
    h, w = img1.shape[:2]
    try:
        img2_resized = cv2.resize(img2, (w, h), interpolation=cv2.INTER_NEAREST)
        
        # Penanganan channel yang berbeda (misal: (H,W,3) vs (H,W))
        if img1.ndim == 3 and img2_resized.ndim == 2:
            img2_resized = cv2.cvtColor(img2_resized, cv2.COLOR_GRAY2BGR)
        elif img1.ndim == 2 and img2_resized.ndim == 3:
            img1 = cv2.cvtColor(img1, cv2.COLOR_BGR2GRAY) # Ubah img1 juga ke grayscale
        
        # Penanganan jika setelah resize masih ada perbedaan channel (misalnya (H,W,4) vs (H,W,3))
        # Dalam konteks ini, kita asumsikan gambar yang diolah adalah 3-channel (BGR)
        if img1.shape != img2_resized.shape:
             min_h = min(img1.shape[0], img2_resized.shape[0])
             min_w = min(img1.shape[1], img2_resized.shape[1])
             img1 = img1[:min_h, :min_w]
             img2_resized = img2_resized[:min_h, :min_w]

        return img1, img2_resized
    except Exception:
        # Jika resize gagal, kembalikan array 0
        return np.zeros_like(img1), np.zeros_like(img1)

def compute_npcr(img1: np.ndarray, img2: np.ndarray) -> float:
    """Hitung Number of Pixel Change Rate (NPCR) sebagai persentase."""
    img1, img2 = _ensure_same_size(img1, img2)
    diff_pixels = np.count_nonzero(img1 != img2)
    total = img1.size
    if total == 0:
        return 0.0
    return (diff_pixels / total) * 100.0


def compute_uaci(img1: np.ndarray, img2: np.ndarray) -> float:
    """Hitung Unified Average Change Intensity (UACI) sebagai persentase."""
    img1, img2 = _ensure_same_size(img1, img2)
    
    # Pastikan kedua gambar memiliki ukuran yang sama
    if img1.size == 0 or img2.size == 0:
        return 0.0
    
    # Pastikan ukuran sama
    if img1.shape != img2.shape:
        return 0.0
 
    # MENGHILANGKAN MASALAH 'bad operand type for abs(): 'str'' dengan memastikan tipe data float
    # Konversi ke float32 untuk menghindari overflow
    img1_float = img1.astype(np.float32)
    img2_float = img2.astype(np.float32)
    
    # Hitung selisih absolut
    diff = np.abs(img1_float - img2_float)
    total_diff = np.sum(diff)
    
    # img1.size adalah M x N x C (jumlah total elemen)
    total_max = 255.0 * img1.size
    if total_max == 0:
        return 0.0
    
    # Hitung UACI sebagai persentase
    uaci_val = (total_diff / total_max) * 100.0
    
    # Pastikan nilai valid
    if np.isnan(uaci_val) or np.isinf(uaci_val):
        return 0.0
    
    return float(uaci_val)


def _bit_count_uint8(arr: np.ndarray) -> np.ndarray:
    """Membuat tabel lookup untuk menghitung bit 1 dalam setiap byte."""
    table = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)
    return table[arr]


def compute_bit_difference_percent(a: np.ndarray, b: np.ndarray) -> float:
    """Hitung Bit Error Rate (BER) atau Avalanche Effect (AE) sebagai persentase bit berbeda."""
    a, b = _ensure_same_size(a, b)
    # Pastikan tipe data uint8 untuk XOR bitwise
    a_u8 = a.astype(np.uint8)
    b_u8 = b.astype(np.uint8)
    xor_vals = np.bitwise_xor(a_u8, b_u8)
    diff_bits = _bit_count_uint8(xor_vals).sum()
    total_bits = a_u8.size * 8
    if total_bits == 0:
        return 0.0
    return (diff_bits / total_bits) * 100.0

def enc_bytes_to_preview(path: str) -> np.ndarray:
    """
    Mengambil data terenkripsi (bytes), mengubahnya menjadi array, dan 
    memformatnya menjadi gambar 180x135x3 untuk preview.
    """
    if not os.path.exists(path):
        # Jika file belum ada (misal di-reset), kembalikan array 0
        return np.zeros((135, 180, 3), dtype=np.uint8)

    with open(path, 'rb') as f:
        # Baca data terenkripsi (skip IV 8 byte)
        enc_data = f.read()[8:]
    
    # Konversi data byte mentah menjadi array 1D
    byte_array = np.frombuffer(enc_data, dtype=np.uint8)
    
    # Ukuran preview tetap (180x135)
    target_size = 180 * 135 * 3
    
    
    if byte_array.size < target_size:
        # Jika file terlalu kecil, tambahkan padding nol
        pad_len = target_size - byte_array.size
        preview_arr = np.pad(byte_array, (0, pad_len), 'constant', constant_values=0)
    else:
        # Ambil hanya bagian yang diperlukan
        preview_arr = byte_array[:target_size]
        
    # Bentuk kembali menjadi gambar 3-channel (BGR)
    preview_img_cv = preview_arr.reshape((135, 180, 3))
    return preview_img_cv

def enc_bytes_to_image_same_size(path: str, target_shape: tuple) -> np.ndarray:
    """
    Mengambil data terenkripsi (bytes) dan mengubahnya menjadi gambar dengan ukuran yang sama dengan target_shape.
    Digunakan untuk perhitungan metrik yang akurat (UACI, NPCR, dll).
    """
    if not os.path.exists(path):
        return np.zeros(target_shape, dtype=np.uint8)
    
    with open(path, 'rb') as f:
        enc_data = f.read()[8:]  # Skip IV
    
    byte_array = np.frombuffer(enc_data, dtype=np.uint8)
    target_size = np.prod(target_shape)
    
    if byte_array.size < target_size:
        pad_len = target_size - byte_array.size
        padded_arr = np.pad(byte_array, (0, pad_len), 'constant', constant_values=0)
    else:
        padded_arr = byte_array[:target_size]
    
    # Reshape ke target shape
    img = padded_arr.reshape(target_shape)
    return img

def calculate_metrics_for_image(img_cv: np.ndarray, orig_cv: np.ndarray = None, col_name: str = "asli") -> Dict[str, Any]:
    """
    Hitung metrik keamanan. Diperbaiki untuk konsistensi PSNR/BER/NPCR/UACI.
    """
    if img_cv.size == 0:
         return {"size_kb": 0.0, "mse": "-", "psnr": "-", "npcr": "-", "uaci": "-", "entropy": 0.0, "ber": "-", "ncc": "-", "avalanche": "-"}

    # Menghitung ukuran dan entropi
    try:
        h, w, c = img_cv.shape
    except ValueError:
        # Jika array 1D, asumsikan 1 channel (penting untuk AE yang menggunakan data byte 1D)
        if img_cv.ndim == 1:
             h = img_cv.size
             w = 1
             c = 1
        else:
             return {"size_kb": 0.0, "mse": "-", "psnr": "-", "npcr": "-", "uaci": "-", "entropy": 0.0, "ber": "-", "ncc": "-", "avalanche": "-"}

    size_kb = img_cv.size / 1024.0
    img_flat = img_cv.flatten()
    entropy_val = _calculate_entropy(img_flat)

    if col_name == "asli":
        return {"size_kb": size_kb, "mse": "-", "psnr": "-", "npcr": "-", "uaci": "-", "entropy": entropy_val, "ber": "-", "ncc": "-", "avalanche": "-"}

    if orig_cv is None or orig_cv.size == 0:
        return {"size_kb": size_kb, "mse": "-", "psnr": "-", "npcr": "-", "uaci": "-", "entropy": entropy_val, "ber": "-", "ncc": "-", "avalanche": "-"}

    # Pastikan ukuran sama untuk perhitungan
    orig_same, cur_same = _ensure_same_size(orig_cv, img_cv)

    # Common diffs - Hitung semua metrik perbandingan
    mse_val = _calculate_mse(orig_same, cur_same)
    psnr_val = compute_psnr(mse_val)
    npcr = compute_npcr(orig_same, cur_same)
    uaci = compute_uaci(orig_same, cur_same)
    ber = compute_bit_difference_percent(orig_same, cur_same)
    
    # Pastikan semua nilai adalah float yang valid (bukan string, None, NaN, atau Inf)
    if not isinstance(npcr, (float, int)) or np.isnan(npcr) or np.isinf(npcr):
        npcr = 0.0
    npcr = float(npcr)
    
    if not isinstance(uaci, (float, int)) or np.isnan(uaci) or np.isinf(uaci):
        uaci = 0.0
    uaci = float(uaci)
    
    # Hitung NCC untuk semua kolom (kecuali asli)
    orig_flat = orig_same.flatten()
    cur_flat = cur_same.flatten()
    ncc_val = 0.0  # Default value, bukan "-"
    if len(orig_flat) > 1 and len(cur_flat) > 1 and len(orig_flat) == len(cur_flat):
        try:
            ncc_corr = np.corrcoef(orig_flat, cur_flat)[0, 1]
            # Pastikan nilai valid (bukan NaN atau Inf)
            if not np.isnan(ncc_corr) and not np.isinf(ncc_corr):
                ncc_val = float(ncc_corr)
            else:
                ncc_val = 0.0
        except Exception as e:
            ncc_val = 0.0
    
    metrics = {
        "size_kb": size_kb,
        "mse": mse_val,
        "psnr": psnr_val,
        "npcr": npcr,
        "uaci": uaci,
        "ber": ber,
        "entropy": entropy_val,
        "ncc": ncc_val
    }

    if col_name == "enkripsi":
        metrics["avalanche"] = ber # BER enkripsi vs asli
        # AE Kunci (modifikasi kunci) dihitung di luar dan dimasukkan via self.ae_results
        
    elif col_name == "dekripsi":
        # Perbaiki metrik untuk dekripsi sempurna
        EPS = 1e-10
        if mse_val < EPS:
            metrics["psnr"] = float('inf')
            metrics["ber"] = 0.0
            # NPCR/UACI harus 0.0 untuk dekripsi sempurna
            metrics["npcr"] = 0.0 
            metrics["uaci"] = 0.0
            # NCC untuk dekripsi sempurna seharusnya mendekati 1.0 (korelasi sempurna)
            try:
                ncc_corr = np.corrcoef(orig_flat, cur_flat)[0, 1]
                metrics["ncc"] = float(ncc_corr) if not np.isnan(ncc_corr) else 1.0
            except:
                metrics["ncc"] = 1.0
        
        metrics["avalanche"] = "-" # Tidak relevan di kolom dekripsi
        
    return metrics

def test_avalanche_effect(base_key: bytes, orig_path: str, rounds: int = 10, modified_key: bytes = None) -> Tuple[float, float, float, bytes, bytes]:
    """
    Uji Avalanche Effect dengan membandingkan Base Key vs Modified Key (dihasilkan otomatis atau disediakan manual).
    Mengembalikan: avg_bit_diff (BER), avg_npcr, avg_uaci, base_key, modified_key
    """
    try:
        if not orig_path or not os.path.exists(orig_path):
             return 0.0, 0.0, 0.0, base_key, modified_key if modified_key else derive_ae_key(base_key)

        # Batasi ukuran data input untuk mempercepat pengujian AE
        MAX_AE_DATA_SIZE = 1000000 
        
        with open(orig_path, 'rb') as f:
            data = f.read(MAX_AE_DATA_SIZE)
        padded_data = pad8(data)
        
        # Jika modified_key tidak disediakan, gunakan AE 1-bit flip otomatis
        if modified_key is None:
            modified_key = derive_ae_key(base_key)
        
        # Pastikan kunci memiliki panjang yang benar
        if len(base_key) != KEY_LEN or len(modified_key) != KEY_LEN:
             raise ValueError("Panjang kunci tidak valid (harus 16 byte / 32 HEX char).")
        
        total_bit_diff = 0.0
        total_npcr = 0.0
        total_uaci = 0.0
        
        # Lakukan iterasi hanya jika pengujian AE Otomatis (rounds > 1) atau AE Manual (rounds = 1)
        # Khusus untuk AE Manual/Custom, kita hanya perlu 1 iterasi (rounds=1) karena modified_key sudah final.
        num_rounds = 1 if modified_key else rounds
        
        for _ in range(num_rounds):
            base_iv = get_random_bytes(8)
            
            base_cipher = CAST.new(base_key, CAST.MODE_CBC, base_iv)
            enc_base = base_cipher.encrypt(padded_data)
            
            cipher_mod = CAST.new(modified_key, CAST.MODE_CBC, base_iv)
            enc_mod = cipher_mod.encrypt(padded_data)
            
            base_arr = np.frombuffer(enc_base, dtype=np.uint8)
            mod_arr = np.frombuffer(enc_mod, dtype=np.uint8)
            
            # Batasi ukuran untuk perhitungan metrik (agar lebih cepat)
            limit = min(base_arr.size, mod_arr.size, 3000000)
            base_arr = base_arr[:limit]
            mod_arr = mod_arr[:limit]
                 
            bit_diff = compute_bit_difference_percent(base_arr, mod_arr)
            total_bit_diff += bit_diff
            
            total_npcr += compute_npcr(base_arr, mod_arr)
            total_uaci += compute_uaci(base_arr, mod_arr)

        avg_bit_diff = total_bit_diff / num_rounds
        avg_npcr = total_npcr / num_rounds
        avg_uaci = total_uaci / num_rounds
        
        return avg_bit_diff, avg_npcr, avg_uaci, base_key, modified_key
        
    except ValueError as ve:
        raise ve
    except Exception as e:
        print(f"Error saat menguji Avalanche Effect: {e}")
        return 0.0, 0.0, 0.0, base_key, modified_key

def generate_histogram(img_cv: np.ndarray) -> plt.Figure:
    """Menghasilkan plot histogram (intensitas) 3-channel (BGR)."""
    fig, ax = plt.subplots(figsize=(3, 2), dpi=100)
    colors = ('b', 'g', 'r')
    
    # Hitung dan plot histogram per channel
    for i, color in enumerate(colors):
        # Penanganan jika img_cv bukan 3-channel (misalnya preview enkripsi)
        if img_cv.ndim == 3:
            hist = cv2.calcHist([img_cv], [i], None, [256], [0, 256])
            ax.plot(hist, color=color, alpha=0.7)
        elif img_cv.ndim == 2 and i == 0:
             # Grayscale hanya channel 0
             hist = cv2.calcHist([img_cv], [0], None, [256], [0, 256])
             ax.plot(hist, color='gray', alpha=0.9)
             break


    ax.set_title('Histogram Intensitas (0-256)', fontsize=8)
    ax.set_xlabel('Intensitas Piksel', fontsize=6)
    ax.set_ylabel('Frekuensi Relatif', fontsize=6)
    ax.tick_params(axis='both', which='major', labelsize=6)
    ax.set_xlim([0, 256])
    fig.tight_layout(pad=0.1)
    return fig

def find_diff_index(hex1: str, hex2: str) -> int:
    """Mencari indeks karakter heksadesimal pertama yang berbeda."""
    for i, (b, m) in enumerate(zip(hex1, hex2)):
        if b != m:
            return i
    return -1

# ---------------- GUI Class ----------------

class App(tk.Tk):
    def __init__(self):
        
        super().__init__()
        self.title("🔒 Aplikasi Enkripsi & Dekripsi Gambar")
        self.geometry("1280x800")

        self.orig_cv = self.enc_cv = self.dec_cv = None
        self.orig_img_path = self.enc_path = self.dec_path = None
        self.base_key = None 
        self.modified_key = None 

        self.image_refs = {}
        self.hist_canvas = {}
        self.metrics_labels = {}
        self.image_labels = {}
    
        self.ae_results: Dict[str, float] = {} 

        self._build_ui()

    # --- Bagian UI yang diubah ---
    def _build_ui(self):
        main_frame = ttk.Frame(self)
        main_frame.pack(fill="both", expand=True, padx=10, pady=10)

        title_lbl = ttk.Label(main_frame, text="🔒 Aplikasi Enkripsi & Dekripsi Gambar", font=("Segoe UI", 15, "bold"))
        title_lbl.pack(fill="x", pady=(0, 6))

        top_bar = ttk.Frame(main_frame)
        top_bar.pack(fill="x", pady=(0, 8))

    
        left_inputs = ttk.Frame(top_bar)
        left_inputs.pack(side="left", fill="x", expand=True)

        input_frame = ttk.LabelFrame(left_inputs, text="Input Gambar", padding=8)
        input_frame.pack(fill="x")
        ttk.Label(input_frame, text="Pilih gambar:").pack(side="left", padx=(0, 5))
        self.entry_path = ttk.Entry(input_frame, width=40)
        self.entry_path.pack(side="left", padx=4)
        self.browse_btn = ttk.Button(input_frame, text="Browse", command=self.load_image, width=10)
        self.browse_btn.pack(side="left", padx=4)

        # --- FRAME UTAMA KUNCI ---
        key_input_frame = ttk.Frame(left_inputs)
        key_input_frame.pack(fill="x", pady=(6, 0))

        # --- KOLOM 1: INPUT PASSWORD & AE OTOMATIS ---
        pw_frame = ttk.LabelFrame(key_input_frame, text="1. Password (Auto AE)", padding=8)
        pw_frame.pack(side="left", fill="x", expand=True, padx=(0, 5))
        
        ttk.Label(pw_frame, text="Password:").pack(anchor='w', padx=(0, 5), pady=(0, 2)) 
        
        self.pw_entry = ttk.Entry(pw_frame, width=30, show="")
        self.pw_entry.pack(fill='x', padx=4)
        self.pw_entry.bind('<FocusOut>', self.auto_test_ae) 

        self.key_label = ttk.Label(pw_frame, text="Kunci digunakan (HEX): -", font=("Consolas", 8), foreground="#2c3e50")
        self.key_label.pack(anchor='w', padx=4, pady=(5, 0))
        
        self.ae_key_label = ttk.Label(pw_frame, text="AE Otomatis: -", font=("Consolas", 8), foreground="#e74c3c") 
        self.ae_key_label.pack(anchor='w', padx=4)
        # ---------------------------------------------
        
        # --- KOLOM 2: INPUT PASSWORD AE MANUAL ---
        custom_ae_frame = ttk.LabelFrame(key_input_frame, text="2. Password AE ", padding=8)
        custom_ae_frame.pack(side="left", fill="x", expand=True, padx=(5, 0))
        
        ttk.Label(custom_ae_frame, text="Password AE (teks):", font=("Consolas", 8)).pack(anchor='w', pady=(0, 2))
        
        # Input teks password AE
        self.manual_key_entry = ttk.Entry(custom_ae_frame, width=32, font=("Consolas", 9))
        self.manual_key_entry.pack(fill='x', padx=4)

        # Tombol untuk Memicu AE Manual
        self.test_manual_ae_btn = ttk.Button(custom_ae_frame, text="🧪 Uji AE (Password AE)", command=self.test_manual_ae_action, width=15)
        self.test_manual_ae_btn.pack(pady=(8, 0), anchor='e')
        
        self.manual_ae_result_label = ttk.Label(custom_ae_frame, text="AE (Password AE): -", font=("Consolas", 8), foreground="#16a085") 
        self.manual_ae_result_label.pack(anchor='w', padx=4, pady=(5, 0))
        # -------------------------------------------------------------------

        actions_frame = ttk.LabelFrame(top_bar, text="Aksi", padding=8)
        actions_frame.pack(side="right", padx=(8, 0), anchor="n")
        actions_cols = ttk.Frame(actions_frame)
        actions_cols.pack()

        left_actions = ttk.Frame(actions_cols)
        left_actions.pack(side="left", padx=(0, 6), anchor="n")
        right_actions = ttk.Frame(actions_cols)
        right_actions.pack(side="left", anchor="n")

        self.encrypt_btn = ttk.Button(left_actions, text="🔒 Enkripsi", command=self.encrypt_action, width=18)
        self.encrypt_btn.pack(fill="x", pady=2)
    
        self.decrypt_btn = ttk.Button(left_actions, text="🔓 Dekripsi", command=self.decrypt_action, width=18)
        self.decrypt_btn.pack(fill="x", pady=2)
        
        self.analysis_btn = ttk.Button(left_actions, text="📊 Analisis", command=self.analysis_action, width=18) 
        self.analysis_btn.pack(fill="x", pady=2)

        self.download_enc_btn = ttk.Button(right_actions, text="💾 Download Enkripsi", command=self.download_encrypted, width=18)
        self.download_enc_btn.pack(fill="x", pady=2)
        self.download_dec_btn = ttk.Button(right_actions, text="💾 Download Dekripsi", command=self.download_decrypted, width=18) 
        self.download_dec_btn.pack(fill="x", pady=2)
        
        self.clear_btn = ttk.Button(right_actions, text="🗑️ Bersihkan", command=lambda: self.reset_state(full=True), width=18)
        self.clear_btn.pack(fill="x", pady=2)

        analysis_container = ttk.Frame(main_frame)
        analysis_container.pack(fill="both", expand=True)

        self.col1_frame = ttk.LabelFrame(analysis_container, text="Gambar Asli", padding=10)
        self.col1_frame.pack(side="left", fill="both", expand=True, padx=(0, 5))
        self.col2_frame = ttk.LabelFrame(analysis_container, text="Gambar Enkripsi", padding=10)
        self.col2_frame.pack(side="left", fill="both", expand=True, padx=5)
        self.col3_frame = ttk.LabelFrame(analysis_container, text="Gambar Dekripsi", padding=10)
    
        self.col3_frame.pack(side="left", fill="both", expand=True, padx=(5, 0))

        self.setup_column(self.col1_frame, "asli")
        self.setup_column(self.col2_frame, "enkripsi")
        self.setup_column(self.col3_frame, "dekripsi")

    # ... (def setup_column, def _log, def load_image, def create_histogram, def update_metrics tetap sama) ...
    
    def _log(self, text):
        print(text)

    def load_image(self):
        file_path = filedialog.askopenfilename(
            title="Pilih Gambar",
            filetypes=[("Image Files", "*.png;*.jpg;*.jpeg;*.bmp;*.tiff"), ("All Files", "*.*")]
        )
        if not file_path:
            return
        
        self.reset_state(full=False)
        try:
            img_cv = read_image_cv(file_path)
            self.orig_cv = img_cv
            self.orig_img_path = file_path
            self.entry_path.delete(0, "end")
            self.entry_path.insert(0, file_path)

            tk_img = pil_to_tk_image(cv2_to_pil(img_cv))
        
            self.image_labels['asli'].configure(image=tk_img, text="")
            self.image_refs['asli'] = tk_img

            self.update_metrics('asli', img_cv)
            self.create_histogram('asli', img_cv)

            self._log(f"✅ Gambar dimuat: {os.path.basename(file_path)}")
            
            # Pemicu AE Kunci otomatis setelah gambar dimuat (jika password sudah ada)
            self.auto_test_ae()
        except Exception as e:
            messagebox.showerror("Error", f"Gagal memuat gambar: {e}")
            
            self._log(f"❌ Gagal memuat gambar: {e}")

    def create_histogram(self, col_name, img_cv):
        try:
            if self.hist_canvas.get(col_name):
                try:
                    self.hist_canvas[col_name].get_tk_widget().destroy()
                except Exception:
                    pass

            # ... (Logika penentuan parent_frame dan plot histogram) ...
            if col_name == 'asli':
                parent_frame = self.col1_frame
            elif col_name == 'enkripsi':
                parent_frame = self.col2_frame
            else:
                parent_frame = self.col3_frame

            fig = generate_histogram(img_cv)
            
            # Cari frame Histogram di dalam parent_frame
            hist_frame = None
            for child in parent_frame.winfo_children():
                if isinstance(child, ttk.LabelFrame) and child.cget('text') == 'Histogram':
                    hist_frame = child
                    break
            
            if hist_frame:
                canvas = FigureCanvasTkAgg(fig, master=hist_frame)
                canvas_widget = canvas.get_tk_widget()
                canvas_widget.pack(fill="both", expand=True)
                self.hist_canvas[col_name] = canvas
                canvas.draw()
            else:
                self._log("❌ Gagal menemukan frame Histogram.")

        except Exception as e:
            self._log(f"⚠️ Gagal membuat histogram: {e}")

    def update_metrics(self, col_name, img_cv, processing_time=0.0):
        metrics = calculate_metrics_for_image(img_cv, self.orig_cv, col_name)
        try:
            def format_metric(value, fmt):
                # Selalu kembalikan string siap tampil
                if value == float('inf'):
                    return "∞"
                if isinstance(value, (float, int)):
                    try:
                        return f"{value:{fmt}}"
                    except Exception:
                        return str(value)
                return "-"
                
            self.metrics_labels[col_name]['size'].configure(text=f"UKURAN (KB): {format_metric(metrics['size_kb'], '.1f')}")
            self.metrics_labels[col_name]['time'].configure(text=f"WAKTU PROSES: {processing_time:.2f} ms")
            self.metrics_labels[col_name]['mse'].configure(text=f"MSE: {format_metric(metrics.get('mse'), '.3f')}")
            self.metrics_labels[col_name]['psnr'].configure(text=f"PSNR: {format_metric(metrics.get('psnr'), '.3f')} dB")
            
            npcr_val = metrics.get('npcr', '-')
            uaci_val = metrics.get('uaci', '-')
            self.metrics_labels[col_name]['npcr'].configure(text=f"NPCR: {format_metric(npcr_val, '.3f')}%")
            
            # (Simplifikasi update UACI dan NCC, menggunakan nilai dari calculate_metrics_for_image)
            self.metrics_labels[col_name]['uaci'].configure(text=f"UACI: {format_metric(uaci_val, '.3f')}%")
            self.metrics_labels[col_name]['ncc'].configure(text=f"NCC: {format_metric(metrics.get('ncc'), '.4f')}")

            # Avalanche Effect (AE)
            aval_val = metrics.get('avalanche', '-')
            if col_name == 'enkripsi' and self.ae_results:
                aval_val = self.ae_results.get('ber', '-')
                self.metrics_labels[col_name]['avalanche'].configure(text=f"AE KUNCI: {format_metric(aval_val, '.3f')}%")
            else:
                self.metrics_labels[col_name]['avalanche'].configure(text=f"AVALANCHE: {format_metric(aval_val, '.3f')}%")
        
            self.metrics_labels[col_name]['ber'].configure(text=f"BER: {format_metric(metrics.get('ber'), '.3f')}%")
            self.metrics_labels[col_name]['entropy'].configure(text=f"ENTROPY: {format_metric(metrics.get('entropy'), '.4f')}")
            
            # Update Label Kunci di top bar
            if self.base_key:
                self.key_label.configure(text=f"Kunci digunakan (PBKDF2): {self.base_key.hex()[:16]}...")

            if self.ae_results:
                # Menampilkan hasil AE Otomatis
                ae_text = (
                    f"AE Otomatis: {self.ae_results['ber']:.3f}% "
                    f"(NPCR: {self.ae_results['npcr']:.3f}%)"
                )
                self.ae_key_label.configure(text=ae_text)
            else:
                self.ae_key_label.configure(text=f"AE Otomatis: -")

            # Reset AE Kustom Label (karena ini adalah update metrik umum, bukan kustom)
            if col_name == 'enkripsi':
                 self.manual_ae_result_label.configure(text="AE (Password AE): -")

        except Exception as e:
            self._log(f"⚠️ update_metrics failed for {col_name}: {e}")
            import traceback
            self._log(f"Traceback: {traceback.format_exc()}")
            
    # --- AE MANUAL DAN OTOMATIS ---
    
    def test_manual_ae_action(self):
        """Memicu pengujian AE menggunakan Password AE (semua kunci & metrik dari Password AE)."""
        pw_ae_text = self.manual_key_entry.get().strip()  # Password AE (dipakai untuk kunci utama dan AE)
        path = self.orig_img_path

        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Pilih gambar terlebih dahulu.")
            return

        if not pw_ae_text or len(pw_ae_text) < 4:
            messagebox.showerror("Error", "Masukkan Password AE.")
            return
        
        self.manual_ae_result_label.configure(text="AE (Password AE): ⏳ Menghitung...")
        self.key_label.configure(text=f"Kunci digunakan: Menghitung...")
        
        self.encrypt_btn.config(state=tk.DISABLED)
        self.test_manual_ae_btn.config(state=tk.DISABLED)

        def worker():
            try:
                # Semua kunci bersumber dari Password AE
                base_key = derive_key(pw_ae_text)          # kunci dasar untuk enkripsi/dekripsi & metrik
                manual_key_bytes = derive_ae_key(base_key) # kunci AE = 1-bit flip dari Password AE
                
                # Uji AE dengan kunci manual (rounds=1 karena kunci sudah spesifik)
                ae_ber, ae_npcr, ae_uaci, base_k, mod_k = test_avalanche_effect(
                    base_key, path, rounds=1, modified_key=manual_key_bytes
                )
                
                self.base_key = base_k
                self.modified_key = mod_k
                
                ae_custom_results = {
                    'ber': ae_ber, 
                    'npcr': ae_npcr, 
                    'uaci': ae_uaci
                }
                
                self.after(0, lambda: self.log_key_comparison(ae_custom_results, is_manual=True))
                
            except ValueError as ve:
                self.after(0, lambda: messagebox.showerror("Error Kunci", str(ve)))
                self.after(0, lambda: self.manual_ae_result_label.configure(text="AE (Password AE): Gagal"))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Error", f"Pengujian AE dengan Password AE gagal: {e}"))
                self.after(0, lambda: self.manual_ae_result_label.configure(text="AE (Password AE): Gagal"))
            finally:
                self.after(0, lambda: self.encrypt_btn.config(state=tk.NORMAL))
                self.after(0, lambda: self.test_manual_ae_btn.config(state=tk.NORMAL))


        threading.Thread(target=worker, daemon=True).start()

    
    def auto_test_ae(self, event=None):
        """Memicu pengujian Avalanche Effect otomatis berbasis Password AE."""
        pw_ae = self.manual_key_entry.get().strip()  # Password AE sebagai sumber kunci utama
        path = self.orig_img_path
        
        if not pw_ae or len(pw_ae) < 4 or not path or not os.path.exists(path):
            self.update_metrics_after_ae_test() # Reset labels jika input tidak valid
            return

        self.key_label.configure(text=f"Kunci digunakan: Menghitung...")
        self.ae_key_label.configure(text="AE Otomatis: ⏳ Menghitung...")
        
        self.encrypt_btn.config(state=tk.DISABLED, text="⏳ Uji AE Kunci...")
        self.decrypt_btn.config(state=tk.DISABLED)
        self.analysis_btn.config(state=tk.DISABLED)
        self.test_manual_ae_btn.config(state=tk.DISABLED)

        def worker():
            try:
                base_key = derive_key(pw_ae)
                # Uji AE Otomatis (menggunakan derive_ae_key di dalam test_avalanche_effect)
                ae_ber, ae_npcr, ae_uaci, base_k, mod_k = test_avalanche_effect(base_key, path, rounds=10, modified_key=None)
                
                self.base_key = base_k
                self.modified_key = mod_k
                self.ae_results = {'ber': ae_ber, 'npcr': ae_npcr, 'uaci': ae_uaci}
                
                self.after(0, self.update_metrics_after_ae_test)
                self.after(0, lambda: self.log_key_comparison(self.ae_results, is_manual=False)) # Log otomatis
                
            except Exception as e:
                self.after(0, lambda: self._log(f"❌ Pengujian AE Otomatis gagal: {e}"))
                self.after(0, lambda: self.ae_key_label.configure(text="AE Otomatis: Gagal"))
            finally:
                self.after(0, lambda: self.encrypt_btn.config(state=tk.NORMAL, text="🔒 Enkripsi"))
                self.after(0, lambda: self.decrypt_btn.config(state=tk.NORMAL))
                self.after(0, lambda: self.analysis_btn.config(state=tk.NORMAL))
                self.after(0, lambda: self.test_manual_ae_btn.config(state=tk.NORMAL))

        threading.Thread(target=worker, daemon=True).start()

    def update_metrics_after_ae_test(self):
        """Memperbarui label metrik kunci dan AE di main thread."""
        if self.base_key:
            self.key_label.configure(text=f"Kunci digunakan (PBKDF2): {self.base_key.hex()}") # Tampilkan full HEX key

        if self.ae_results:
            ae_text = (
                f"AE Otomatis: {self.ae_results['ber']:.3f}% "
                f"(NPCR: {self.ae_results['npcr']:.3f}%)"
            )
            self.ae_key_label.configure(text=ae_text)
        else:
            self.ae_key_label.configure(text="AE Otomatis: -")

    def log_key_comparison(self, ae_results: Dict[str, float], is_manual: bool):
        """Mencetak perbandingan Base Key dan Modified Key ke konsol, menyorot perbedaan HEX."""
        if not self.base_key or not self.modified_key:
            return

        base_hex = self.base_key.hex()
        mod_hex = self.modified_key.hex()
        
        diff_index = find_diff_index(base_hex, mod_hex)
        
        # Buat string perbandingan dengan menyorot karakter yang berbeda
        highlight_str = [' '] * 32
        
        if diff_index != -1:
            end_diff = diff_index
            while end_diff < 32 and base_hex[end_diff] != mod_hex[end_diff]:
                highlight_str[end_diff] = '^'
                end_diff += 1
            
            diff_indicator = "".join(highlight_str)
            
            title = "🔑 VERIFIKASI AE OTOMATIS (1-bit Flip)" if not is_manual else "🧪 VERIFIKASI AE (Password AE)"
            
            self._log("\n" + "="*70)
            self._log(title)
            self._log("   (Perhatikan karakter '^' yang menandai karakter HEX yang berbeda)")
            self._log("="*70)
            self._log(f"Kunci Base (Original):    {base_hex}")
            self._log(f"Perubahan Karakter:    {diff_indicator}")
            self._log(f"Kunci Modifikasi (AE):  {mod_hex}")
            self._log("----------------------------------------------------------------------")
            self._log(f"AE Hasil: {ae_results.get('ber', '-'):.3f}% (NPCR: {ae_results.get('npcr', '-'):.3f}%)")
            self._log("----------------------------------------------------------------------\n")
            
            # Update label AE (Password AE) di GUI jika pengujian manual
            if is_manual:
                 self.manual_ae_result_label.configure(text=f"AE (Password AE): {ae_results.get('ber', '-'):.3f}%")
        else:
            self._log("\n" + "="*70)
            self._log("⚠️ PERINGATAN KUNCI")
            self._log(f"Kunci Base dan Kunci Modifikasi sama! AE tidak terdeteksi (0% perubahan).")
            self._log("="*70 + "\n")
            if is_manual:
                 self.manual_ae_result_label.configure(text="AE (Password AE): 0.000%")
        

        
    # ... (Sisa fungsi encrypt_action, decrypt_action, analysis_action, download_encrypted, download_decrypted, reset_state tetap sama) ...
    
    def setup_column(self, parent_frame, col_name):
        lbl = ttk.Label(parent_frame, text="(Belum ada)", anchor="center")
        lbl.pack(pady=(0, 10))
        self.image_labels[col_name] = lbl

        metric_title = {
            "asli": "Metrik (Gambar Asli)",
            "enkripsi": "Metrik (Enkripsi)",
            "dekripsi": "Metrik (Dekripsi)"
        }.get(col_name, "Metrik")

        metrics_frame = ttk.LabelFrame(parent_frame, text=metric_title, padding=4)
        metrics_frame.pack(fill="x", pady=(0, 8))

        self.metrics_labels[col_name] = {}

        two_col = ttk.Frame(metrics_frame)
        two_col.pack(fill="x")

        left_col = ttk.Frame(two_col)
    
        left_col.pack(side="left", fill="x", expand=True)
        right_col = ttk.Frame(two_col)
        right_col.pack(side="left", fill="x", expand=True, padx=(8, 0))

        # Reorder metrik agar AE dan BER berada di kolom Enkripsi/Dekripsi
        left_metrics = ["size", "time", "mse", "psnr", "npcr"]
        right_metrics = ["uaci", "avalanche", "ber", "entropy", "ncc"]

        for metric in left_metrics:
            lblm = ttk.Label(left_col, text=f"{metric.upper()}: -", font=("Consolas", 8))
            lblm.pack(anchor="w")
        
            self.metrics_labels[col_name][metric] = lblm

        for metric in right_metrics:
            lblm = ttk.Label(right_col, text=f"{metric.upper()}: -", font=("Consolas", 8))
            lblm.pack(anchor="w")
            self.metrics_labels[col_name][metric] = lblm

        hist_frame = ttk.LabelFrame(parent_frame, text="Histogram", padding=5)
        hist_frame.pack(fill="both", expand=True)
        self.hist_canvas[col_name] = None
    
    def encrypt_action(self):
        path = self.orig_img_path
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Pilih gambar terlebih dahulu.")
            return
        pw_ae = self.manual_key_entry.get().strip()  # Password AE sebagai sumber kunci utama
        if not pw_ae or len(pw_ae) < 4:
            messagebox.showwarning("Password AE", "Masukkan Password AE minimal 4 karakter.")
            return

        self._log("⏳ Memulai enkripsi (kunci dari Password AE)...")
        
        # Pastikan AE sudah dihitung (jika belum, hitung sekarang)
        if not self.ae_results:
            self._log("⚠️ AE belum dihitung. Menjalankan AE test (Password AE) sebelum enkripsi...")
            try:
                # Jalankan AE test sinkronis dengan Password AE
                ae_ber, ae_npcr, ae_uaci, key, mod_k = test_avalanche_effect(derive_key(pw_ae), path, rounds=10, modified_key=None)
                self.base_key = key
                self.ae_results = {'ber': ae_ber, 'npcr': ae_npcr, 'uaci': ae_uaci}
                self.modified_key = mod_k 
                self.after(0, self.update_metrics_after_ae_test)
                self.after(0, lambda: self.log_key_comparison(self.ae_results, is_manual=False))
            except Exception as e:
                self.base_key = derive_key(pw_ae) # Fallback key
                self._log(f"❌ Gagal sinkron AE test: {e}. Melanjutkan dengan kunci dasar Password AE.")


        def worker():
            start_time = time.time()
            try:
                # Kunci sudah tersedia di self.base_key dari auto_test_ae atau AE fallback
                key = self.base_key if self.base_key else derive_key(pw_ae)
                
                # 2. Proses Enkripsi
                with open(path, 'rb') as f:
                    data = f.read()

                iv = get_random_bytes(8)
                cipher = CAST.new(key, CAST.MODE_CBC, iv)
    
                enc_data = cipher.encrypt(pad8(data))

                base, ext = os.path.splitext(path)
                out = f"{base}_enc.enc" # Ubah nama file agar tidak ada ekstensi ganda
                with open(out, 'wb') as f:
                    f.write(iv + enc_data)

        
                self.enc_path = out
                processing_time = (time.time() - start_time) * 1000.0

                # 3. Update GUI
                
                try:
                    self.enc_cv = enc_bytes_to_preview(out) # Menggunakan fungsi enc_bytes_to_preview
                    tk_img = pil_to_tk_image(cv2_to_pil(self.enc_cv))
                    self.image_labels['enkripsi'].configure(image=tk_img, text="")
                    self.image_refs['enkripsi'] = tk_img
                    # Update metrik termasuk NPCR dan UACI (membandingkan gambar asli vs terenkripsi)
                    self.after(0, lambda: self.update_metrics('enkripsi', self.enc_cv, processing_time))
                    self.after(0, lambda: self.create_histogram('enkripsi', self.enc_cv))
                except Exception as preview_e:
                    self.after(0, lambda: self._log(f"❌ Gagal membuat preview enkripsi: {preview_e}"))
                    self.after(0, lambda: self.image_labels['enkripsi'].configure(image=None, text="File Enkripsi (Gagal Preview)"))
                    self.enc_cv = np.zeros((1,1,3), dtype=np.uint8) # Set array 0 untuk metrik

                self._log(f"✅ Enkripsi selesai: {os.path.basename(out)} ({human_size(os.path.getsize(out))})")
                self.after(0, lambda: messagebox.showinfo("Selesai", "Enkripsi berhasil!"))
            except Exception as e:
    
                self.after(0, lambda: messagebox.showerror("Error", f"Enkripsi gagal: {e}"))
                self.after(0, lambda: self._log(f"❌ Enkripsi gagal: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def decrypt_action(self):
        path = self.enc_path
        if not path or not os.path.exists(path) or not path.endswith(".enc"):
            messagebox.showerror("Error", "Lakukan enkripsi/pilih file terenkripsi terlebih dahulu.")
            
            return
        pw_ae = self.manual_key_entry.get().strip()
        if not pw_ae:
            messagebox.showwarning("Password AE", "Masukkan Password AE terlebih dahulu.")
            return

        self._log("⏳ Memulai dekripsi...")

        def worker():
            start_time = time.time()
            try:
    
                key = derive_key(pw_ae)
                
                with open(path, 'rb') as f:
                    data = f.read()

                iv, enc = data[:8], data[8:]
                
                # DEKRIPSI
                decrypted_bytes = CAST.new(key, CAST.MODE_CBC, iv).decrypt(enc)
                dec_data = unpad8(decrypted_bytes)
                

                base = path.rsplit('.', 1)[0].rsplit('_enc', 1)[0]
                # Gunakan ekstensi asli dari path gambar awal jika ada, jika tidak, gunakan png
                ext = os.path.splitext(self.orig_img_path or base)[1] if self.orig_img_path else ".png"
                out = f"{base}_dec{ext}"

                try:
                    dec_img = Image.open(BytesIO(dec_data))
                    
                    # Pastikan format dan simpan
                    if dec_img.mode != 'RGB':
                        dec_img = dec_img.convert('RGB')
                    
                    # Simpan file dekripsi
                    dec_img.save(out)
                    self.dec_path = out
                    
                    # Konversi ke OpenCV array untuk metrik dan preview
                    self.dec_cv = cv2.cvtColor(np.array(dec_img), cv2.COLOR_RGB2BGR)

                    processing_time = (time.time() - start_time) * 1000.0

                    # Update GUI
                    tk_img = pil_to_tk_image(dec_img)
                    self.image_labels['dekripsi'].configure(image=tk_img, text="")
                    self.image_refs['dekripsi'] = tk_img
                    
                    self.after(0, lambda: self.update_metrics('dekripsi', self.dec_cv, processing_time))
                    self.after(0, lambda: self.create_histogram('dekripsi', self.dec_cv))

                    self._log(f"✅ Dekripsi selesai: {os.path.basename(out)}")
                    self.after(0, lambda: messagebox.showinfo("Selesai", "Dekripsi berhasil!"))

                except ValueError as e:
                    self.after(0, lambda: messagebox.showerror("Error", f"Gagal dekripsi: Padding atau format file tidak valid. Cek password!"))
                    self.after(0, lambda: self._log(f"❌ Gagal dekripsi (Padding/Format): {e}"))
                    self.dec_cv = np.zeros((1,1,3), dtype=np.uint8)
                    self.after(0, lambda: self.update_metrics('dekripsi', self.dec_cv, processing_time))
                
                except Exception as e:
                    self.after(0, lambda: messagebox.showerror("Error", f"Gagal dekripsi: {e}"))
                    self.after(0, lambda: self._log(f"❌ Gagal dekripsi: {e}"))
                    self.dec_cv = np.zeros((1,1,3), dtype=np.uint8)
                    self.after(0, lambda: self.update_metrics('dekripsi', self.dec_cv, processing_time))


            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Error", f"Dekripsi gagal total: {e}"))
                self.after(0, lambda: self._log(f"❌ Dekripsi gagal total: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def analysis_action(self):
        # Jalankan ulang metrik jika ada perubahan (misal baru memasukkan orig_cv)
        if self.orig_cv is not None:
            self.update_metrics('asli', self.orig_cv)
        if self.enc_cv is not None:
            self.update_metrics('enkripsi', self.enc_cv)
        if self.dec_cv is not None:
            self.update_metrics('dekripsi', self.dec_cv)
        
        # Jalankan ulang AE test jika kunci ada
        pw = self.pw_entry.get().strip()
        if pw and self.orig_img_path:
            self.auto_test_ae() # Gunakan fungsi auto_test_ae untuk re-analisis AE
        else:
            messagebox.showwarning("Analisis", "Masukkan password dan muat gambar untuk analisis penuh.")
            
    def download_encrypted(self):
        if not self.enc_path or not os.path.exists(self.enc_path):
            messagebox.showerror("Error", "Belum ada file terenkripsi untuk diunduh.")
            return

        initial_dir = os.path.dirname(self.enc_path) if self.enc_path else os.getcwd()
        default_file = os.path.basename(self.enc_path) if self.enc_path else "encrypted_file.enc"

        save_path = filedialog.asksaveasfilename(
            defaultextension=".enc",
            initialdir=initial_dir,
            initialfile=default_file,
            filetypes=[("Encrypted File", "*.enc"), ("All Files", "*.*")]
        )

        if save_path:
            try:
                shutil.copy(self.enc_path, save_path)
                messagebox.showinfo("Berhasil", f"File terenkripsi berhasil disimpan ke:\n{save_path}")
                self._log(f"✅ Download enkripsi: {save_path}")
            except Exception as e:
                messagebox.showerror("Error", f"Gagal menyimpan file: {e}")
                self._log(f"❌ Gagal download enkripsi: {e}")

    def download_decrypted(self):
        if not self.dec_path or not os.path.exists(self.dec_path):
            messagebox.showerror("Error", "Belum ada file hasil dekripsi untuk diunduh.")
            return

        # Mendapatkan ekstensi dari file hasil dekripsi
        ext = os.path.splitext(self.dec_path)[1]
        
        initial_dir = os.path.dirname(self.dec_path) if self.dec_path else os.getcwd()
        default_file = os.path.basename(self.dec_path) if self.dec_path else f"decrypted_image{ext}"

        save_path = filedialog.asksaveasfilename(
            defaultextension=ext,
            initialdir=initial_dir,
            initialfile=default_file,
            filetypes=[("Image File", f"*{ext}"), ("All Files", "*.*")]
        )

        if save_path:
            try:
                shutil.copy(self.dec_path, save_path)
                messagebox.showinfo("Berhasil", f"File dekripsi berhasil disimpan ke:\n{save_path}")
                self._log(f"✅ Download dekripsi: {save_path}")
            except Exception as e:
                messagebox.showerror("Error", f"Gagal menyimpan file: {e}")
                self._log(f"❌ Gagal download dekripsi: {e}")

    def reset_state(self, full=True):
        """Meriset status aplikasi."""
        self.orig_cv = self.enc_cv = self.dec_cv = None
        self.base_key = None
        self.modified_key = None 
        
        if full:
             self.orig_img_path = self.enc_path = self.dec_path = None
             self.entry_path.delete(0, "end")
             self.pw_entry.delete(0, "end")
             self.manual_key_entry.delete(0, "end")

        for col in ['asli', 'enkripsi', 'dekripsi']:
            # Reset Image Preview
            self.image_labels[col].configure(image=None, text="(Belum ada)")
            if col in self.image_refs:
                 del self.image_refs[col]

            # Reset Histograms
            if self.hist_canvas.get(col):
                self.hist_canvas[col].get_tk_widget().destroy()
                del self.hist_canvas[col]
            
            # Reset Metrics
            for metric in self.metrics_labels[col]:
                if metric == 'time':
                    self.metrics_labels[col][metric].configure(text=f"{metric.upper()}: -")
                elif metric == 'size':
                    self.metrics_labels[col][metric].configure(text=f"UKURAN (KB): -")
                elif metric in ['psnr', 'npcr', 'uaci', 'ber', 'avalanche']:
                    self.metrics_labels[col][metric].configure(text=f"{metric.upper()}: -%")
                else:
                    self.metrics_labels[col][metric].configure(text=f"{metric.upper()}: -")
        
        # Reset AE Results and Key Label
        self.ae_results = {}
        self.key_label.configure(text="Kunci digunakan: -")
        self.ae_key_label.configure(text="AE Otomatis: -")
        self.manual_ae_result_label.configure(text="AE Kustom: -")
        
        self.update() # Memaksa update UI
        self._log(f"🧹 Status direset (Full: {full}).")


if __name__ == "__main__":
    app = App()
    app.mainloop()
