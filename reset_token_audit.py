"""
Checkpoint 4 - Cryptographic Security Audit: Password Reset (Discord)
Komponen yang diuji: PEMBANGKITAN & VERIFIKASI TOKEN RESET

CATATAN PENTING: internal Discord tidak dipublikasikan. File ini adalah MODEL
REFERENSI berdasarkan OWASP Forgot Password Cheat Sheet, bukan kode Discord.
Tujuannya membuktikan secara eksperimen mengapa tiap keputusan desain penting.

Jalankan: python3 reset_token_audit.py   (hanya pustaka standar Python 3.8+)
"""
import hashlib
import hmac
import math
import random
import secrets
import time

# --------------------------------------------------------------------------
# EKSPERIMEN 1 - Ruang kunci: kenapa brute force token mustahil?
# --------------------------------------------------------------------------
def exp1_keyspace():
    print("=== EKSPERIMEN 1: ruang pencarian token ===")
    rate = 1e9  # asumsi sangat murah hati: 1 miliar tebakan/detik
    year = 365.25 * 24 * 3600
    for name, bits in [("OTP 6 digit", math.log2(10**6)),
                       ("token 128-bit", 128),
                       ("token 256-bit (32 byte)", 256)]:
        space = 2 ** bits
        t = space / 2 / rate / year  # rata-rata: separuh ruang
        print(f"{name:26s} ruang=2^{bits:6.1f}  rata-rata waktu @1e9/s = {t:.3e} tahun")
    # OTP 6 digit hanya aman kalau ada rate limit:
    for attempts in (5, 10, 100):
        print(f"OTP 6 digit, {attempts:3d} percobaan diizinkan -> peluang tebakan "
              f"berhasil = {attempts/1e6:.4%}")
    print()


# --------------------------------------------------------------------------
# Model referensi layanan reset (sesuai OWASP)
# --------------------------------------------------------------------------
class ResetService:
    TTL = 3600  # detik

    def __init__(self, clock=time.time):
        self.db = {}      # user -> (sha256(token), expiry, used)
        self.clock = clock

    @staticmethod
    def _h(token: str) -> bytes:
        # SHA-256 cukup untuk token acak berentropi tinggi (OWASP Password
        # Storage CS). KDF lambat (bcrypt/Argon2) untuk password pilihan manusia.
        return hashlib.sha256(token.encode()).digest()

    def issue(self, user: str) -> str:
        token = secrets.token_urlsafe(32)               # CSPRNG, 256 bit
        self.db[user] = (self._h(token), self.clock() + self.TTL, False)
        return token                                     # dikirim via email; hanya hash disimpan

    def redeem(self, user: str, token: str) -> bool:
        rec = self.db.get(user)
        if not rec:
            return False
        h, exp, used = rec
        ok = (hmac.compare_digest(h, self._h(token))     # waktu konstan
              and self.clock() < exp and not used)
        if ok:
            self.db[user] = (h, exp, True)               # sekali pakai
        return ok


# --------------------------------------------------------------------------
# EKSPERIMEN 2 - Sifat keamanan model referensi
# --------------------------------------------------------------------------
def exp2_properties():
    print("=== EKSPERIMEN 2: sifat keamanan token ===")
    now = [1_000_000.0]
    svc = ResetService(clock=lambda: now[0])

    t = svc.issue("alice")
    print("token valid dipakai pertama kali :", svc.redeem("alice", t))
    print("replay token yang sama (harus F) :", svc.redeem("alice", t))

    t1 = svc.issue("alice"); t2 = svc.issue("alice")
    print("token lama setelah token baru (F):", svc.redeem("alice", t1))
    print("token baru (T)                   :", svc.redeem("alice", t2))

    t3 = svc.issue("alice"); now[0] += ResetService.TTL + 1
    print("token kedaluwarsa (harus F)      :", svc.redeem("alice", t3))

    now[0] = 1_000_000.0
    t4 = svc.issue("bob")
    leaked_hash = svc.db["bob"][0].hex()
    # Jika DB bocor, penyerang hanya punya hash; hash tidak bisa dipakai sebagai token
    print("hash dari DB dipakai sbg token(F):", svc.redeem("bob", leaked_hash))
    print("1 karakter berubah pada token (F):", svc.redeem("bob", t4[:-1] + ("A" if t4[-1] != "A" else "B")))
    print("avalanche: sha256 sebelum vs sesudah ubah 1 karakter")
    a = ResetService._h(t4); b = ResetService._h(t4[:-1] + ("A" if t4[-1] != "A" else "B"))
    diff = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
    print(f"  bit berbeda = {diff}/256 (ideal ~128)")
    print()


# --------------------------------------------------------------------------
# EKSPERIMEN 3 - Token BURUK: PRNG non-kriptografis yang di-seed waktu
# --------------------------------------------------------------------------
def weak_token(seed_time: int) -> str:
    r = random.Random(seed_time)           # Mersenne Twister, seed = detik
    return "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(32))


def exp3_weak_token_attack():
    print("=== EKSPERIMEN 3: serangan pada token berbasis PRNG ber-seed waktu ===")
    issued_at = int(time.time())
    victim_token = weak_token(issued_at)    # korban minta reset; token dikirim ke email korban
    # Penyerang TIDAK melihat email, hanya tahu kira-kira kapan korban minta reset
    # (mis. dia sendiri yang memicu reset dan melihat waktu server dari header HTTP Date).
    window = 600                             # tebakan: +/- 5 menit
    tried = 0
    t0 = time.time()
    for s in range(issued_at - window // 2, issued_at + window // 2):
        tried += 1
        if weak_token(s) == victim_token:
            print(f"TOKEN KORBAN DITEMUKAN setelah {tried} tebakan "
                  f"({time.time()-t0:.3f} detik). Panjang 32 karakter tidak menolong:")
            print(f"  entropi nominal ~ {32*math.log2(36):.0f} bit, entropi efektif ~ "
                  f"{math.log2(window):.1f} bit")
            break
    print()


if __name__ == "__main__":
    exp1_keyspace()
    exp2_properties()
    exp3_weak_token_attack()
