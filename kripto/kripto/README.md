# Aplikasi Enkripsi Gambar CAST 128-bit

Aplikasi Python untuk mengenkripsi dan mendekripsi gambar menggunakan algoritma CAST 128-bit. Aplikasi ini dilengkapi dengan antarmuka GUI yang mudah digunakan dengan layout 3 kolom untuk menampilkan gambar asli, terenkripsi, dan terdekripsi secara bersamaan.

## Fitur

- Enkripsi gambar dengan algoritma CAST 128-bit
- Dekripsi gambar yang sudah terenkripsi
- Interface GUI berbasis tkinter dengan layout 3 kolom
- Keamanan tinggi menggunakan PBKDF2 untuk menghasilkan kunci dari password
- Analisis metrik kriptografi lengkap (MSE, PSNR, NPCR, UACI, BER, Entropy, dll)
- Visualisasi histogram untuk analisis distribusi pixel
- Multi-threading agar operasi berjalan di background thread dan UI tetap responsif
- Mendukung berbagai format gambar (JPG, PNG, BMP, GIF, TIFF)
- Fitur Avalanche Effect (AE) untuk pengujian keamanan

## Persyaratan Sistem

- Python 3.7 atau lebih baru
- Sistem operasi: Windows, Linux, atau macOS
- Minimal 4GB RAM (disarankan 8GB untuk file gambar besar)
- Ruang disk cukup untuk menyimpan file gambar

## Instalasi

### 1. Clone atau Download Repository

```bash
git clone <repository-url>
cd kripto_7/kripto/kripto
```

### 2. Setup Virtual Environment (Disarankan)

Membuat virtual environment membantu mengisolasi dependencies proyek ini dari proyek Python lainnya.

**Windows:**
```bash
python -m venv venv
venv\Scripts\activate
```

**Linux/macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

Install semua package yang diperlukan:

```bash
pip install -r requirements.txt
```

### 4. Jalankan Aplikasi

```bash
python final_app_3column.py
```

## Dependencies dan Penjelasan Library

Aplikasi ini menggunakan beberapa library Python yang penting:

### Core Libraries

- **Pillow (PIL)** - Library untuk manipulasi dan pemrosesan gambar. Digunakan untuk membaca, menulis, dan mengkonversi format gambar.

- **pycryptodome** - Library kriptografi yang menyediakan algoritma CAST 128-bit. Digunakan untuk enkripsi dan dekripsi gambar, serta PBKDF2 untuk key derivation dari password.

- **opencv-python (cv2)** - Library computer vision yang powerful. Digunakan untuk membaca gambar dengan berbagai format, melakukan operasi pada array gambar, dan komputasi metrik kriptografi.

- **numpy** - Library untuk komputasi numerik dengan array multidimensi. Digunakan untuk operasi matematika pada data gambar, perhitungan metrik, dan manipulasi array pixel.

- **matplotlib** - Library untuk visualisasi data. Digunakan untuk membuat histogram distribusi pixel dan grafik analisis kriptografi.

### Built-in Libraries

- **tkinter** - GUI framework yang sudah termasuk dengan Python. Digunakan untuk membuat antarmuka pengguna aplikasi. Jika tkinter tidak tersedia:
  - Ubuntu/Debian: `sudo apt-get install python3-tk`
  - Windows: Biasanya sudah termasuk dengan Python
  - macOS: Biasanya sudah termasuk dengan Python

## Cara Penggunaan

### Enkripsi Gambar

1. Buka aplikasi dengan menjalankan `python final_app_3column.py`
2. Klik tombol "Browse" untuk memilih gambar yang akan dienkripsi
3. Masukkan password yang kuat (disarankan minimal 8 karakter dengan kombinasi huruf, angka, dan simbol)
4. Klik tombol "Enkripsi" di kolom tengah
5. Tunggu proses enkripsi selesai
6. File terenkripsi akan ditampilkan di kolom tengah dan disimpan dengan ekstensi `.enc` di lokasi yang sama dengan file asli

### Dekripsi Gambar

1. Masukkan password yang sama dengan yang digunakan saat enkripsi
2. Pilih file gambar yang sudah terenkripsi (ekstensi `.enc`) dengan tombol "Browse"
3. Klik tombol "Dekripsi" di kolom kanan
4. Tunggu proses dekripsi selesai
5. File hasil dekripsi akan ditampilkan di kolom kanan dan disimpan dengan nama `[nama_file]_decrypted.jpg`

### Analisis Metrik

1. Setelah melakukan enkripsi dan dekripsi, aplikasi akan otomatis menghitung metrik kriptografi
2. Klik tombol "Analisis" untuk melihat hasil analisis lengkap
3. Metrik akan ditampilkan di bagian bawah aplikasi, termasuk:
   - **MSE (Mean Squared Error)**: Mengukur perbedaan rata-rata
   - **PSNR (Peak Signal-to-Noise Ratio)**: Rasio sinyal terhadap noise
   - **NPCR (Number of Pixels Change Rate)**: Persentase pixel yang berubah
   - **UACI (Unified Average Changing Intensity)**: Rata-rata perubahan intensitas
   - **BER (Bit Error Rate)**: Persentase bit yang berbeda
   - **Entropy**: Mengukur keacakan data
4. Histogram akan ditampilkan untuk melihat distribusi pixel pada setiap gambar

### Fitur Avalanche Effect (AE)

Aplikasi mendukung pengujian Avalanche Effect untuk memverifikasi bahwa perubahan kecil pada kunci menghasilkan perubahan besar pada ciphertext:

1. Gunakan fitur "Password (Auto AE)" untuk enkripsi otomatis dengan AE
2. Atau gunakan "Kunci Manual (HEX)" untuk memasukkan kunci custom dalam format hexadecimal
3. Hasil AE akan ditampilkan setelah analisis

## Keamanan

Aplikasi ini menggunakan beberapa mekanisme keamanan:

- **CAST 128-bit**: Menggunakan algoritma enkripsi CAST 128-bit yang merupakan algoritma block cipher yang aman dan telah terstandarisasi.

- **PBKDF2**: Password di-hash menggunakan PBKDF2 (Password-Based Key Derivation Function 2) dengan 100,000 iterasi untuk meningkatkan keamanan terhadap brute-force attack.

- **Salt**: Menggunakan salt yang konsisten untuk keamanan tambahan dan memastikan password yang sama menghasilkan kunci yang sama.

- **CBC Mode**: Menggunakan Cipher Block Chaining mode dengan IV (Initialization Vector) random untuk setiap enkripsi, memastikan bahwa file yang sama dienkripsi dengan password yang sama akan menghasilkan ciphertext yang berbeda.

## Struktur File

```
kripto/
├── final_app_3column.py    # File utama aplikasi (GUI 3 kolom)
├── cast_key_manager.py     # Modul untuk manajemen kunci CAST dengan PBKDF2
├── requirements.txt         # Daftar dependencies Python
└── README.md                # Dokumentasi ini
```

## Metrik Kriptografi yang Tersedia

Aplikasi ini menyediakan berbagai metrik untuk menganalisis kualitas enkripsi:

### Metrik Keamanan (Original vs Encrypted)

- **MSE (Mean Squared Error)**: Mengukur perbedaan rata-rata antara gambar asli dan terenkripsi. Nilai lebih tinggi berarti enkripsi lebih baik mengubah gambar.

- **PSNR (Peak Signal-to-Noise Ratio)**: Rasio sinyal terhadap noise dalam satuan dB. Nilai lebih tinggi berarti perbedaan lebih besar (enkripsi lebih baik).

- **NPCR (Number of Pixels Change Rate)**: Persentase pixel yang berubah setelah enkripsi. Nilai mendekati 100% berarti hampir semua pixel berubah.

- **UACI (Unified Average Changing Intensity)**: Rata-rata perubahan intensitas pixel. Mengukur seberapa besar perubahan nilai pixel.

- **BER (Bit Error Rate)**: Persentase bit yang berbeda antara gambar asli dan terenkripsi. Nilai lebih tinggi berarti enkripsi lebih baik.

- **Shannon Entropy**: Mengukur keacakan data. Nilai lebih tinggi (mendekati 8 untuk 8-bit image) berarti data lebih acak dan enkripsi lebih baik.

### Metrik Integritas (Original vs Decrypted)

- **SSIM (Structural Similarity Index)**: Indeks kesamaan struktural antara gambar asli dan hasil dekripsi. Nilai mendekati 1 berarti sangat mirip (dekripsi berhasil).

- **Hash Comparison**: Perbandingan hash SHA-256 untuk memastikan file asli dan hasil dekripsi identik.

## Catatan Penting

1. **Simpan Password**: Pastikan Anda mengingat password yang digunakan karena tidak ada cara untuk memulihkan gambar tanpa password yang benar. Aplikasi ini tidak menyimpan password.

2. **Backup File Asli**: Selalu buat backup file asli sebelum melakukan enkripsi. Jika terjadi kesalahan atau lupa password, file asli masih bisa digunakan.

3. **Password Kuat**: Gunakan password yang kuat dengan kombinasi:
   - Huruf besar (A-Z)
   - Huruf kecil (a-z)
   - Angka (0-9)
   - Simbol (!@#$%^&*, dll)
   - Minimal 8 karakter, disarankan 12+ karakter

4. **Format Output**: File yang didekripsi akan selalu disimpan dalam format JPG, meskipun file asli dalam format lain.

5. **File Besar**: Untuk file gambar besar (beberapa MB), proses enkripsi dan dekripsi mungkin memakan waktu lebih lama. Pastikan aplikasi tidak ditutup selama proses berlangsung.

6. **Virtual Environment**: Disarankan menggunakan virtual environment untuk mengisolasi dependencies. Folder `venv/` tidak perlu di-commit ke repository karena sudah ada di `.gitignore`.

## Troubleshooting

### Error "InvalidToken" atau "Decryption Failed"

Error ini biasanya terjadi karena:

- Password yang dimasukkan salah atau tidak sesuai dengan yang digunakan saat enkripsi
- File yang dipilih bukan file terenkripsi (tidak memiliki ekstensi `.enc`)
- File terenkripsi rusak atau tidak lengkap

**Solusi**: Pastikan password benar dan file yang dipilih adalah file terenkripsi yang valid.

### Error "File tidak ditemukan" atau "OpenCV gagal memuat file"

Error ini terjadi jika:

- Path file salah atau file sudah dipindah
- File sudah dihapus
- Format file tidak didukung
- File corrupt

**Solusi**: Pastikan path file benar, file masih ada, dan format file didukung (JPG, PNG, BMP, GIF, TIFF).

### Error "Password salah"

Error ini terjadi jika:

- Password yang dimasukkan tidak sesuai dengan password saat enkripsi
- Ada spasi tambahan di awal atau akhir password
- Keyboard layout berbeda (misalnya menggunakan keyboard layout yang berbeda)

**Solusi**: Cek kembali password yang digunakan saat enkripsi, pastikan tidak ada spasi tambahan, dan pastikan keyboard layout sama.

### Aplikasi tidak bisa dibuka atau "ModuleNotFoundError"

Jika aplikasi tidak bisa dibuka, kemungkinan:

- Dependencies belum diinstall dengan lengkap
- Python version tidak sesuai (harus 3.7 atau lebih baru)
- Virtual environment tidak diaktifkan
- Ada konflik dengan package lain

**Solusi**: 
1. Pastikan virtual environment aktif (jika menggunakan venv)
2. Install ulang dependencies: `pip install -r requirements.txt`
3. Pastikan Python version sesuai: `python --version`
4. Jika masih error, coba install ulang dengan: `pip install --upgrade -r requirements.txt`

### Tkinter tidak ditemukan

Jika muncul error tentang tkinter:

**Windows**: Biasanya sudah termasuk dengan Python. Jika tidak, install ulang Python dengan opsi "tcl/tk and IDLE".

**Ubuntu/Debian**: 
```bash
sudo apt-get update
sudo apt-get install python3-tk
```

**macOS**: Biasanya sudah termasuk. Jika tidak, install dengan Homebrew atau install ulang Python.

## Virtual Environment

### Mengapa Menggunakan Virtual Environment?

Virtual environment membantu:
- Mengisolasi dependencies proyek ini dari proyek Python lainnya
- Menghindari konflik versi library
- Memudahkan deployment dan sharing proyek
- Memastikan semua developer menggunakan versi library yang sama

### Cara Menggunakan Virtual Environment

1. **Buat virtual environment:**
   ```bash
   python -m venv venv
   ```

2. **Aktifkan virtual environment:**
   - Windows: `venv\Scripts\activate`
   - Linux/macOS: `source venv/bin/activate`

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Jalankan aplikasi:**
   ```bash
   python final_app_3column.py
   ```

5. **Deactivate virtual environment (setelah selesai):**
   ```bash
   deactivate
   ```

**Catatan**: Folder `venv/` tidak perlu di-commit ke repository karena sudah ada di `.gitignore`. Setiap developer atau user harus membuat virtual environment sendiri.

---

Selamat menggunakan aplikasi enkripsi gambar.
