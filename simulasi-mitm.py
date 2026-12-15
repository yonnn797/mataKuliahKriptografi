"""Simulasi protokol online voting: blind signature RSA, enkripsi HPKE-like,
Shamir 2-dari-3, rantai hash, dan beberapa serangan Eve.
Untuk BELAJAR saja (RSA tanpa PSS, bukan RFC 9474 penuh). Butuh: pip install cryptography
"""
import os, secrets, hashlib
from math import gcd
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization as ser

H = lambda *p: hashlib.sha256(b"|".join(p)).digest()
raw = lambda pub: pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
EID = b"bem-2026"

def fdh(msg, N):  # hash -> bilangan < N (full-domain hash sederhana)
    out = b"".join(H(msg, bytes([i])) for i in range(N.bit_length() // 256 + 1))
    return int.from_bytes(out, "big") % N

# ---------- Shamir 2-dari-3 (polinom derajat 1 atas bilangan prima besar) ----------
P = 2**521 - 1
def shamir_split(secret):
    a = secrets.randbelow(P)
    return [(x, (secret + a * x) % P) for x in (1, 2, 3)]
def shamir_combine(sh):
    (x1, y1), (x2, y2) = sh[:2]
    slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    return (y1 - slope * x1) % P

# ---------- HPKE sederhana: X25519 + HKDF + AES-256-GCM dengan AAD ----------
def _key(shared): return HKDF(hashes.SHA256(), 32, None, b"evote-v1/ballot").derive(shared)
def hpke_seal(pk_t, pt, aad):
    eph = x25519.X25519PrivateKey.generate()
    nonce = os.urandom(12)
    ct = AESGCM(_key(eph.exchange(pk_t))).encrypt(nonce, pt, aad)
    return raw(eph.public_key()), nonce, ct
def hpke_open(sk_t, box, aad):
    epk, nonce, ct = box
    shared = sk_t.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
    return AESGCM(_key(shared)).decrypt(nonce, ct, aad)  # InvalidTag jika diubah

# ---------- Setup: kunci tiap pihak ----------
ea_sk = rsa.generate_private_key(65537, 2048)           # dokumen: 3072 (2048 agar cepat)
nums = ea_sk.private_numbers(); N, e, d = nums.public_numbers.n, 65537, nums.d
bb_sk = ed25519.Ed25519PrivateKey.generate()            # kunci receipt BB
t_sk = x25519.X25519PrivateKey.generate()               # SK_T / PK_T
t_shares = shamir_split(int.from_bytes(t_sk.private_bytes(
    ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()), "big"))
CANDIDATES = {1: "Paslon A", 2: "Paslon B"}

voters = {f"2407{i:05d}": ed25519.Ed25519PrivateKey.generate() for i in range(1, 6)}
voter_roll = {v: k.public_key() for v, k in voters.items()}   # pendaftaran luring
issued, used_challenges = set(), set()                         # state EA
seen_serials, chain, ballots = set(), [b"genesis"], []         # state BB

# ---------- EA ----------
def ea_issue(voter_id, m_blind, bind, sig, chal):
    voter_roll[voter_id].verify(sig, b"authz" + EID + chal + str(m_blind).encode() + bind)
    assert voter_id in voter_roll and voter_id not in issued, "bukan pemilih / sudah ambil token"
    issued.add(voter_id)                       # ditandai SEBELUM menandatangani
    return pow(m_blind, d, N)                  # s' = (m')^d mod N

# ---------- BB ----------
def bb_submit(serial, s, box):
    assert pow(s, e, N) == fdh(EID + serial, N), "token tidak sah"
    assert serial not in seen_serials, "serial sudah dipakai (replay/double vote)"
    seen_serials.add(serial)
    chain.append(H(chain[-1], serial, H(box[2]))); ballots.append((serial, box))
    return len(chain) - 1, chain[-1], bb_sk.sign(b"receipt" + EID + str(len(chain) - 1).encode() + chain[-1])

# ---------- Pemilih: Fase 1 + Fase 2 ----------
def vote(voter_id, choice):
    sk = voters[voter_id]
    # Fase 1: minta token buta ke EA
    serial = os.urandom(32); m = fdh(EID + serial, N)
    while True:
        r = secrets.randbelow(N)
        if gcd(r, N) == 1: break
    m_blind = m * pow(r, e, N) % N
    chal, bind = os.urandom(32), os.urandom(32)     # bind = TLS exporter (disimulasikan)
    sig = sk.sign(b"authz" + EID + chal + str(m_blind).encode() + bind)
    s = ea_issue(voter_id, m_blind, bind, sig, chal) * pow(r, -1, N) % N   # buka samaran
    assert pow(s, e, N) == m
    # Fase 2: koneksi baru, tanpa identitas
    vote_pt = str(choice).encode().ljust(64, b"\0")                         # padding
    box = hpke_seal(t_sk.public_key(), vote_pt, b"ballot" + EID + serial)
    seq, entry, receipt = bb_submit(serial, s, box)
    bb_sk.public_key().verify(receipt, b"receipt" + EID + str(seq).encode() + entry)
    return serial, s, box

if __name__ == "__main__":
    print("== Pemilihan normal ==")
    ids = list(voters)
    tokens = {}
    for v, c in zip(ids[:4], [1, 2, 1, 1]):
        tokens[v] = vote(v, c); print(f"{v} memilih, receipt valid")

    print("\n== Serangan Eve ==")
    def attack(name, fn):
        try: fn(); print(f"[BERHASIL?!] {name}")
        except (AssertionError, InvalidSignature, InvalidTag) as ex:
            print(f"[DITOLAK] {name} -> {type(ex).__name__} {ex}")
    serial, s, box = tokens[ids[0]]
    attack("Replay (serial, s, ct)", lambda: bb_submit(serial, s, box))
    attack("Token kedua dari pemilih yang sama", lambda: vote(ids[0], 2))
    attack("Token palsu ke BB", lambda: bb_submit(os.urandom(32), secrets.randbelow(N), box))
    attack("Ubah ct saat tally", lambda: hpke_open(t_sk, (box[0], box[1], box[2][:-1] + bytes([box[2][-1] ^ 1])), b"ballot" + EID + serial))
    attack("Eve ganti m' pada permintaan token", lambda: voter_roll[ids[4]].verify(
        voters[ids[4]].sign(b"authz" + EID + b"c" * 32 + b"1" + b"b" * 32),
        b"authz" + EID + b"c" * 32 + b"999" + b"b" * 32))
    attack("Tally dini dengan 1 pecahan", lambda: hpke_open(
        x25519.X25519PrivateKey.from_private_bytes(t_shares[0][1].to_bytes(66, "big")[-32:]), box, b"ballot" + EID + serial))

    print("\n== Tally (2 trustee menggabungkan pecahan) ==")
    sk_rec = shamir_combine([t_shares[0], t_shares[2]])
    sk_t = x25519.X25519PrivateKey.from_private_bytes(sk_rec.to_bytes(32, "big"))
    tally = {}
    for serial, box in ballots:
        c = int(hpke_open(sk_t, box, b"ballot" + EID + serial).rstrip(b"\0"))
        tally[CANDIDATES[c]] = tally.get(CANDIDATES[c], 0) + 1
    print(tally)
    check = b"genesis"
    for serial, box in ballots: check = H(check, serial, H(box[2]))
    print("Rantai hash konsisten:", check == chain[-1])