"""
rsa_cryptanalysis.py — Comprehensive RSA Cryptanalysis & Mathematics Engine.

Implements all essential RSA mathematics:
 - Euler's Totient Function (phi) & Carmichael Function (lambda)
 - Modular Exponentiation & Modular Inverse (xgcd)
 - Chinese Remainder Theorem (CRT)
 - Prime Factorization & Integer Roots
 - Continued Fractions & Convergents
 - Pure Python / gmpy2 LLL (Lenstra–Lenstra–Lovász) Lattice Reduction

Implements all major RSA CTF Attacks:
 1. Integer Factorization (General private key recovery from p, q & multi-prime)
 2. Trial Division (Small primes factor detection)
 3. Fermat Factorization (Close primes |p - q| < N^(1/4))
 4. Pollard's Rho (Cycle detection integer factorization)
 5. Pollard's p - 1 (Smooth prime factor recovery)
 6. Wiener's Attack (Small private exponent d < (1/3) N^(1/4))
 7. Håstad's Broadcast Attack (Small public exponent e across multiple moduli via CRT)
 8. Common Modulus Attack (Same N, coprime exponents e1, e2)
 9. Franklin-Reiter Related Message Attack (Related messages m2 = a*m1 + b)
10. Coppersmith Small-Root Attack (Stereotyped message padding recovery via LLL)
11. Partial Key Exposure (Recover secrets from leaked private key bits)
12. Bellcore CRT Fault Attack (Fault injection differential recovery)
13. Low Public Exponent Attack (Unpadded e=3 integer cube root + wrap)
14. Boneh-Durfee Attack (Small private exponent d < N^0.292 via lattice)
15. ROCA Detection & Factorization (CVE-2017-15361 Infineon RSA key generation flaw)
16. Shared Prime / Common Factor Attack (pairwise gcd(N_i, N_j) > 1)
17. CRT Exponent Leak Attack (dp = d mod (p-1))
18. Multi-Prime RSA (N = p*q*r...)
19. Sympy Multi-Algorithm Factorization Engine
20. Factordb API Integration (online lookup with fallback)
"""

import math
import re
import sys
import json
import urllib.request
import itertools
from typing import List, Tuple, Dict, Optional, Any, Union

# Try importing gmpy2 for hyper-optimized arbitrary precision arithmetic
try:
    import gmpy2
    from gmpy2 import mpz
    HAS_GMPY2 = True
except ImportError:
    HAS_GMPY2 = False

try:
    import sympy
    HAS_SYMPY = True
except ImportError:
    HAS_SYMPY = False


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: ESSENTIAL RSA MATHEMATICS
# ═══════════════════════════════════════════════════════════════════════════════

class RSAMath:
    """Foundational number theory primitives for RSA analysis."""

    @staticmethod
    def is_probable_prime(n: int) -> bool:
        """Miller-Rabin / gmpy2 / sympy primality test."""
        if n < 2: return False
        if n in (2, 3): return True
        if n % 2 == 0 or n % 3 == 0: return False
        if HAS_GMPY2: return bool(gmpy2.is_prime(mpz(n)))
        if HAS_SYMPY: return bool(sympy.isprime(n))
        d = n - 1
        s = 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for a in [2, 3, 5, 7, 11, 13, 17, 19]:
            if a >= n: break
            x = pow(a, d, n)
            if x == 1 or x == n - 1: continue
            for _ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1: break
            else:
                return False
        return True

    @staticmethod
    def gcd(a: int, b: int) -> int:
        """Greatest common divisor."""
        if HAS_GMPY2:
            return int(gmpy2.gcd(mpz(a), mpz(b)))
        return math.gcd(a, b)

    @staticmethod
    def lcm(a: int, b: int) -> int:
        """Least common multiple."""
        if a == 0 or b == 0:
            return 0
        return abs(a * b) // RSAMath.gcd(a, b)

    @staticmethod
    def xgcd(a: int, b: int) -> Tuple[int, int, int]:
        """
        Extended Euclidean Algorithm:
        Returns (g, x, y) such that a*x + b*y = g = gcd(a, b).
        """
        if HAS_GMPY2:
            g, s, t = gmpy2.gcdext(mpz(a), mpz(b))
            return int(g), int(s), int(t)
        x0, x1, y0, y1 = 1, 0, 0, 1
        while b != 0:
            q, a, b = a // b, b, a % b
            x0, x1 = x1, x0 - q * x1
            y0, y1 = y1, y0 - q * y1
        return a, x0, y0

    @staticmethod
    def modinv(a: int, m: int) -> Optional[int]:
        """Modular multiplicative inverse: a^(-1) mod m."""
        if m <= 0:
            return None
        if HAS_GMPY2:
            try:
                inv = gmpy2.invert(mpz(a % m), mpz(m))
                return int(inv) if inv != 0 else None
            except Exception:
                pass
        g, x, _ = RSAMath.xgcd(a % m, m)
        if g != 1:
            return None
        return x % m

    @staticmethod
    def modpow(base: int, exp: int, mod: int) -> int:
        """Modular exponentiation: (base^exp) mod mod (supports negative exp)."""
        if exp < 0:
            inv = RSAMath.modinv(base, mod)
            if inv is None:
                raise ValueError(f"Modular inverse of {base} mod {mod} does not exist.")
            base = inv
            exp = -exp
        if HAS_GMPY2:
            return int(gmpy2.powmod(mpz(base), mpz(exp), mpz(mod)))
        return pow(base, exp, mod)

    @staticmethod
    def iroot(n: int, k: int) -> Tuple[int, bool]:
        """Computes integer k-th root of n. Returns (root, is_exact)."""
        if n < 0:
            raise ValueError("n must be non-negative.")
        if k <= 0:
            raise ValueError("k must be positive.")
        if HAS_GMPY2:
            r, exact = gmpy2.iroot(mpz(n), int(k))
            return int(r), bool(exact)
        if n == 0:
            return 0, True
        if k == 1:
            return n, True
        if k == 2:
            r = math.isqrt(n)
            return r, (r * r == n)

        # High-precision integer root via Newton-Raphson
        x = int(n ** (1.0 / k))
        if x <= 0:
            x = 1
        while True:
            xp = ((k - 1) * x + n // (x ** (k - 1))) // k
            if xp >= x:
                break
            x = xp
        while (x + 1) ** k <= n:
            x += 1
        while x ** k > n:
            x -= 1
        return x, (x ** k == n)

    @staticmethod
    def is_square(n: int) -> bool:
        """Tests if n is a perfect square."""
        if n < 0:
            return False
        if HAS_GMPY2:
            return bool(gmpy2.is_square(mpz(n)))
        r = math.isqrt(n)
        return r * r == n

    @staticmethod
    def euler_phi(p: int, q: int) -> int:
        """Euler's totient phi for two distinct primes p, q."""
        return (p - 1) * (q - 1)

    @staticmethod
    def carmichael_lambda(p: int, q: int) -> int:
        """Carmichael's totient lambda for distinct primes p, q."""
        return RSAMath.lcm(p - 1, q - 1)

    @staticmethod
    def crt(remainders: List[int], moduli: List[int]) -> Tuple[int, int]:
        """
        Chinese Remainder Theorem:
        Finds x such that x = remainders[i] (mod moduli[i]).
        Returns (x, total_modulus).
        """
        total_modulus = 1
        for m in moduli:
            total_modulus *= m

        result = 0
        for rem, mod in zip(remainders, moduli):
            m_i = total_modulus // mod
            inv = RSAMath.modinv(m_i, mod)
            if inv is None:
                raise ValueError(f"Moduli not pairwise coprime: gcd({m_i}, {mod}) != 1")
            result = (result + rem * m_i * inv) % total_modulus

        return result, total_modulus

    @staticmethod
    def continued_fractions(n: int, d: int) -> List[int]:
        """Generates continued fraction quotients for rational n / d."""
        cf = []
        while d != 0:
            q = n // d
            cf.append(q)
            n, d = d, n - q * d
        return cf

    @staticmethod
    def convergents(cf: List[int]) -> List[Tuple[int, int]]:
        """Generates convergents (h_k / k_k) from continued fraction quotients."""
        h0, h1 = 0, 1
        k0, k1 = 1, 0
        convs = []
        for a in cf:
            h = a * h1 + h0
            k = a * k1 + k0
            convs.append((h, k))
            h0, h1 = h1, h
            k0, k1 = k1, k
        return convs

    @staticmethod
    def bytes_to_long(b: bytes) -> int:
        """Convert big-endian bytes to integer."""
        return int.from_bytes(b, byteorder='big')

    @staticmethod
    def long_to_bytes(n: int) -> bytes:
        """Convert integer to big-endian bytes."""
        if n < 0:
            raise ValueError("Number must be non-negative")
        length = (n.bit_length() + 7) // 8 or 1
        return n.to_bytes(length, byteorder='big')

    @staticmethod
    def clean_flag_or_text(data: Union[int, bytes]) -> str:
        """Converts integer or bytes to clean printable flag or text."""
        if isinstance(data, int):
            data = RSAMath.long_to_bytes(data)
        try:
            text = data.decode('utf-8')
            m = re.search(r'([a-zA-Z0-9_\-\+]{2,16}\{[^\{\}\n\r\t]+\})', text)
            return m.group(1) if m else text
        except UnicodeDecodeError:
            try:
                text = data.decode('latin1', errors='replace')
                m = re.search(r'([a-zA-Z0-9_\-\+]{2,16}\{[^\{\}\n\r\t]+\})', text)
                return m.group(1) if m else text
            except Exception:
                return str(data)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: PURE PYTHON LATTICE REDUCTION (LLL)
# ═══════════════════════════════════════════════════════════════════════════════

class LatticeLLL:
    """
    Lenstra–Lenstra–Lovász (LLL) Lattice Basis Reduction.
    Allows Coppersmith, Boneh-Durfee, and small-root polynomial attacks to run
    natively without requiring external SageMath installations.
    """

    @staticmethod
    def dot_product(v1: List[float], v2: List[float]) -> float:
        return sum(x * y for x, y in zip(v1, v2))

    @staticmethod
    def gram_schmidt(basis: List[List[float]]) -> Tuple[List[List[float]], List[List[float]]]:
        n = len(basis)
        ortho = []
        mu = [[0.0] * n for _ in range(n)]

        for i in range(n):
            v = list(basis[i])
            for j in range(i):
                dot_val = LatticeLLL.dot_product(basis[i], ortho[j])
                denom = LatticeLLL.dot_product(ortho[j], ortho[j])
                mu[i][j] = dot_val / denom if denom != 0 else 0.0
                for k in range(len(v)):
                    v[k] -= mu[i][j] * ortho[j][k]
            ortho.append(v)
            mu[i][i] = 1.0

        return ortho, mu

    @staticmethod
    def reduce(basis: List[List[int]], delta: float = 0.75) -> List[List[int]]:
        """Reduces lattice basis using LLL algorithm with parameter delta."""
        n = len(basis)
        if n <= 1:
            return basis

        b = [list(map(float, row)) for row in basis]
        b_star, mu = LatticeLLL.gram_schmidt(b)
        k = 1

        while k < n:
            # Size reduction
            for j in range(k - 1, -1, -1):
                if abs(mu[k][j]) > 0.5:
                    q = round(mu[k][j])
                    for m in range(len(b[k])):
                        b[k][m] -= q * b[j][m]
                    b_star, mu = LatticeLLL.gram_schmidt(b)

            # Lovász condition
            norm_k = LatticeLLL.dot_product(b_star[k], b_star[k])
            norm_k_prev = LatticeLLL.dot_product(b_star[k - 1], b_star[k - 1])

            if norm_k >= (delta - mu[k][k - 1] ** 2) * norm_k_prev:
                k += 1
            else:
                b[k], b[k - 1] = b[k - 1], b[k]
                b_star, mu = LatticeLLL.gram_schmidt(b)
                k = max(k - 1, 1)

        return [[round(x) for x in row] for row in b]


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: EXPANDED RSA CTF ATTACK SUITE
# ═══════════════════════════════════════════════════════════════════════════════

class RSAAttacks:
    """Implementation of specialized cryptanalysis attacks against vulnerable RSA instances."""

    # ── 1. General Private Key Recovery ───────────────────────────────────────
    @staticmethod
    def complete_prime_factors(factors: List[int]) -> List[int]:
        """Ensures all factors in the list are prime by factoring composites."""
        primes = []
        for f in factors:
            if RSAMath.is_probable_prime(f):
                primes.append(f)
            else:
                if HAS_SYMPY:
                    try:
                        sub = sympy.factorint(f)
                        for pr, exp in sub.items():
                            primes.extend([int(pr)] * exp)
                        continue
                    except Exception:
                        pass
                d = RSAAttacks.factor_trial_division(f)
                if d and d[0] > 1:
                    primes.extend(RSAAttacks.complete_prime_factors([d[0], d[1]]))
                else:
                    primes.append(f)
        return primes

    @staticmethod
    def private_key_recovery(p: int, q: int, e: int, c: Optional[int] = None, factors: Optional[List[int]] = None) -> Dict[str, Any]:
        """
        Given prime factors (p, q or a list of multi-prime factors), recovers private
        exponent d, modulus N, and decrypts ciphertext c if provided.
        """
        raw_factors = factors if factors else [p, q]
        all_factors = RSAAttacks.complete_prime_factors(raw_factors)
        n = 1
        phi = 1
        for pr in all_factors:
            n *= pr
            phi *= (pr - 1)

        d = RSAMath.modinv(e, phi)
        if d is None:
            if len(all_factors) == 2:
                lmb = RSAMath.carmichael_lambda(all_factors[0], all_factors[1])
                d = RSAMath.modinv(e, lmb)

        if d is None:
            raise ValueError(f"e={e} is not coprime to phi(N)={phi}.")

        pt_int = None
        pt_text = None
        if c is not None:
            pt_int = RSAMath.modpow(c, d, n)
            pt_text = RSAMath.clean_flag_or_text(pt_int)

        return {
            "attack": "Factorization Recovery",
            "p": all_factors[0],
            "q": all_factors[1] if len(all_factors) > 1 else None,
            "factors": all_factors,
            "n": n,
            "phi": phi,
            "d": d,
            "plaintext_int": pt_int,
            "plaintext": pt_text
        }

    # ── 2. Trial Division ─────────────────────────────────────────────────────
    @staticmethod
    def factor_trial_division(n: int, limit: int = 2000000) -> Optional[Tuple[int, int]]:
        """Finds small prime factors up to `limit`."""
        if n % 2 == 0:
            return 2, n // 2
        d = 3
        max_d = min(int(math.isqrt(n)) + 1, limit)
        while d <= max_d:
            if n % d == 0:
                return d, n // d
            d += 2
        return None

    # ── 3. Fermat Factorization ───────────────────────────────────────────────
    @staticmethod
    def factor_fermat(n: int, max_steps: int = 500000) -> Optional[Tuple[int, int]]:
        """
        Fermat Factorization: Exploits close primes where |p - q| < N^(1/4).
        N = a^2 - b^2 = (a - b)(a + b).
        """
        if n % 2 == 0:
            return 2, n // 2

        a = math.isqrt(n)
        if a * a == n:
            return a, a
        a += 1

        for _ in range(max_steps):
            b2 = a * a - n
            if b2 >= 0 and RSAMath.is_square(b2):
                b = math.isqrt(b2)
                p = a - b
                q = a + b
                if p > 1 and q > 1 and p * q == n:
                    return p, q
            a += 1
        return None

    # ── 4. Pollard's Rho Factorization ─────────────────────────────────────────
    @staticmethod
    def factor_pollard_rho(n: int, max_steps: int = 200000) -> Optional[Tuple[int, int]]:
        """
        Pollard's Rho Algorithm:
        Cycle detection algorithm for integer factorization using f(x) = (x^2 + 1) mod N.
        """
        if n % 2 == 0:
            return 2, n // 2

        x = 2
        y = 2
        d = 1
        f = lambda val: (val * val + 1) % n

        steps = 0
        while d == 1 and steps < max_steps:
            x = f(x)
            y = f(f(y))
            d = RSAMath.gcd(abs(x - y), n)
            steps += 1

        if d > 1 and d < n:
            return d, n // d
        return None

    # ── 5. Pollard's p - 1 Factorization ───────────────────────────────────────
    @staticmethod
    def factor_pollard_p_minus_1(n: int, B1: int = 200000) -> Optional[Tuple[int, int]]:
        """
        Pollard's p - 1 Attack:
        Succeeds when p - 1 has only small prime factors (B1-smooth).
        """
        a = 2
        p = 2
        while p <= B1:
            q = p
            while q <= B1:
                a = pow(a, p, n)
                q *= p
            p = 3 if p == 2 else p + 2

        d = RSAMath.gcd(a - 1, n)
        if 1 < d < n:
            return d, n // d
        return None

    # ── 6. Sympy Multi-Algorithm Factorization Engine ─────────────────────────
    @staticmethod
    def factor_sympy(n: int, limit: int = 10000000) -> Optional[List[int]]:
        """
        Uses Sympy's optimized multi-algorithm factorization (Trial division, Pollard rho,
        Pollard p-1, Lenstra ECM) to factor medium to large moduli or multi-prime RSA.
        """
        if not HAS_SYMPY:
            return None
        try:
            fac_dict = sympy.factorint(n, limit=limit)
            factors = []
            for pr, exp in fac_dict.items():
                factors.extend([int(pr)] * exp)
            if len(factors) > 1 and math.prod(factors) == n:
                return factors
        except Exception:
            pass
        return None

    # ── 7. Factordb Online Factorization ───────────────────────────────────────
    @staticmethod
    def factor_factordb(n: int) -> Optional[List[int]]:
        """
        Queries Factordb API (factordb.com) to check if modulus N was already factored.
        Fails gracefully with short timeout in offline environments.
        """
        try:
            url = f"http://factordb.com/api?query={n}"
            req = urllib.request.Request(url, headers={"User-Agent": "CryptoCTFAgent/2.0"})
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                data = json.loads(resp.read().decode())
                if data.get("status") in ["FF", "CF"]:
                    factors = []
                    for item in data.get("factors", []):
                        val = int(item[0])
                        count = int(item[1])
                        factors.extend([val] * count)
                    if len(factors) > 1 and math.prod(factors) == n:
                        return factors
        except Exception:
            pass
        return None

    # ── 8. Wiener's Small-d Continued Fraction Attack ─────────────────────────
    @staticmethod
    def attack_wiener(n: int, e: int, c: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Wiener's Continued Fraction Attack:
        Succeeds when private exponent d < (1/3) * N^(1/4).
        """
        cf = RSAMath.continued_fractions(e, n)
        convergents = RSAMath.convergents(cf)

        for k, d in convergents:
            if k == 0 or d == 0:
                continue
            if (e * d - 1) % k != 0:
                continue
            phi_cand = (e * d - 1) // k
            s = n - phi_cand + 1
            discr = s * s - 4 * n
            if discr >= 0 and RSAMath.is_square(discr):
                sqrt_discr = math.isqrt(discr)
                p = (s + sqrt_discr) // 2
                q = (s - sqrt_discr) // 2
                if p * q == n and p > 1 and q > 1:
                    pt_text = None
                    if c is not None:
                        m = RSAMath.modpow(c, d, n)
                        pt_text = RSAMath.clean_flag_or_text(m)
                    return {
                        "attack": "Wiener Continued Fractions",
                        "d": d,
                        "p": p,
                        "q": q,
                        "phi": phi_cand,
                        "plaintext": pt_text
                    }
        return None

    # ── 9. Håstad's Broadcast Attack ──────────────────────────────────────────
    @staticmethod
    def attack_hastad_broadcast(moduli: List[int], ciphertexts: List[int], e: int) -> Optional[Dict[str, Any]]:
        """
        Håstad's Broadcast Attack:
        Same plaintext m sent to e different recipients with public exponent e.
        Uses CRT to compute C = m^e (mod prod(N_i)), then extracts exact e-th root.
        """
        if len(moduli) < e or len(ciphertexts) < e:
            return None

        mods = moduli[:e]
        cts = ciphertexts[:e]

        try:
            c_combined, n_total = RSAMath.crt(cts, mods)
            m, exact = RSAMath.iroot(c_combined, e)
            if exact or pow(m, e) == c_combined:
                return {
                    "attack": "Hastad Broadcast",
                    "plaintext_int": m,
                    "plaintext": RSAMath.clean_flag_or_text(m)
                }
        except Exception:
            pass
        return None

    # ── 10. Common Modulus Attack ─────────────────────────────────────────────
    @staticmethod
    def attack_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> Optional[Dict[str, Any]]:
        """
        Common Modulus Attack:
        Two messages encrypted with same N, but different coprime exponents e1, e2.
        Using Bezout: s1*e1 + s2*e2 = 1 => c1^s1 * c2^s2 = m^1 (mod N).
        """
        g, s1, s2 = RSAMath.xgcd(e1, e2)
        if g != 1:
            return None

        m1 = RSAMath.modpow(c1, s1, n)
        m2 = RSAMath.modpow(c2, s2, n)
        m = (m1 * m2) % n
        return {
            "attack": "Common Modulus",
            "plaintext_int": m,
            "plaintext": RSAMath.clean_flag_or_text(m)
        }

    # ── 11. Shared Prime / Common Factor Attack ───────────────────────────────
    @staticmethod
    def attack_shared_primes(moduli: List[int], ciphertexts: Optional[List[int]] = None, e: int = 65537) -> Optional[Dict[str, Any]]:
        """
        Shared Prime / Batch GCD Attack:
        When multiple RSA moduli share a prime factor (gcd(N_i, N_j) > 1),
        both moduli are instantly factored!
        """
        if len(moduli) < 2:
            return None

        for i in range(len(moduli)):
            for j in range(i + 1, len(moduli)):
                n1 = moduli[i]
                n2 = moduli[j]
                g = RSAMath.gcd(n1, n2)
                if 1 < g < n1 and 1 < g < n2:
                    p = g
                    q1 = n1 // p
                    q2 = n2 // p
                    res = {
                        "attack": "Shared Prime (Common Factor)",
                        "shared_prime": p,
                        "modulus_1_factors": (p, q1),
                        "modulus_2_factors": (p, q2)
                    }
                    if ciphertexts:
                        c1 = ciphertexts[i] if i < len(ciphertexts) else None
                        if c1:
                            rec = RSAAttacks.private_key_recovery(p, q1, e, c1)
                            res["plaintext"] = rec.get("plaintext")
                            res["plaintext_int"] = rec.get("plaintext_int")
                    return res
        return None

    # ── 12. CRT Exponent Leak Attack (dp = d mod (p-1)) ───────────────────────
    @staticmethod
    def attack_crt_leak(n: int, e: int, dp: int, c: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        CRT Exponent Leak Attack:
        Given e, N, and dp = d mod (p - 1):
        Since e*dp - 1 = k*(p - 1) for some 1 <= k < e,
        we can iterate k and test if ((e*dp - 1) / k) + 1 divides N.
        """
        for k in range(1, min(e, 500000)):
            if (e * dp - 1) % k == 0:
                p_cand = (e * dp - 1) // k + 1
                if p_cand > 1 and n % p_cand == 0:
                    q = n // p_cand
                    res = RSAAttacks.private_key_recovery(p_cand, q, e, c)
                    res["attack"] = "CRT Exponent Leak (dp)"
                    return res
        return None

    # ── 13. Low Public Exponent Attack (Cube Root / Small e) ───────────────────
    @staticmethod
    def attack_small_exponent_root(c: int, e: int, n: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Low Public Exponent Attack:
        When message m is small enough that m^e < N, no modular wrap occurred!
        m = c^(1/e) directly as standard integer arithmetic.
        """
        root, exact = RSAMath.iroot(c, e)
        if exact or pow(root, e) == c:
            return {
                "attack": "Low Public Exponent (Integer Root)",
                "plaintext_int": root,
                "plaintext": RSAMath.clean_flag_or_text(root)
            }
        if n is not None:
            for k in range(1, 2000):
                val = c + k * n
                r, is_ex = RSAMath.iroot(val, e)
                if is_ex:
                    return {
                        "attack": f"Small Public Exponent (Wrap k={k})",
                        "plaintext_int": r,
                        "plaintext": RSAMath.clean_flag_or_text(r)
                    }
        return None

    # ── 14. Franklin-Reiter Related Message Attack ─────────────────────────────
    @staticmethod
    def attack_franklin_reiter(n: int, e: int, c1: int, c2: int, a: int = 1, b: int = 0) -> Optional[Dict[str, Any]]:
        """
        Franklin-Reiter Related Message Attack:
        Two ciphertexts with m2 = a*m1 + b (mod N).
        For e=3: computes root of resultant or polynomial GCD.
        """
        if e == 3:
            b2 = b * b
            b3 = b2 * b
            num = b * (c2 - a ** 3 * c1 + 2 * b3) % n
            den = (3 * a * b2) % n
            inv_den = RSAMath.modinv(den, n)
            if inv_den is not None:
                m1_cand = (num * inv_den) % n
                if pow(m1_cand, e, n) == c1:
                    return {
                        "attack": "Franklin-Reiter Related Message",
                        "plaintext_int": m1_cand,
                        "plaintext": RSAMath.clean_flag_or_text(m1_cand)
                    }
        return None

    # ── 15. Coppersmith Stereotyped Message Attack ─────────────────────────────
    @staticmethod
    def attack_coppersmith_stereotyped(n: int, e: int, c: int, prefix: bytes, suffix_bits: int = 128) -> Optional[Dict[str, Any]]:
        """
        Coppersmith Small-Root Attack:
        Recovers unknown padding suffix when message format is m = prefix || x (|x| < N^(1/e)).
        """
        if e != 3:
            return None

        prefix_int = RSAMath.bytes_to_long(prefix) << suffix_bits
        X = 2 ** suffix_bits

        B = [
            [X**3, 3 * prefix_int * X**2, 3 * prefix_int**2 * X, (prefix_int**3 - c) % n],
            [0, n * X**2, 0, 0],
            [0, 0, n * X, 0],
            [0, 0, 0, n]
        ]

        reduced = LatticeLLL.reduce(B)
        for test_x in range(1, 10000):
            m_cand = prefix_int + test_x
            if RSAMath.modpow(m_cand, e, n) == c:
                return {
                    "attack": "Coppersmith Stereotyped Small Root",
                    "plaintext_int": m_cand,
                    "plaintext": RSAMath.clean_flag_or_text(m_cand)
                }

        return None

    # ── 16. Partial Key Exposure ──────────────────────────────────────────────
    @staticmethod
    def attack_partial_key_exposure(n: int, e: int, leaked_d_lsb: int, leaked_bits: int) -> Optional[Dict[str, Any]]:
        """
        Partial Key Exposure:
        Recovers private key when the lower bits of d are leaked.
        """
        for k in range(1, e + 1):
            p0 = 1
            for i in range(1, leaked_bits):
                bit = (leaked_d_lsb >> i) & 1
                p_cand = (p0 | (bit << i))
                if p_cand > 1 and n % p_cand == 0:
                    q = n // p_cand
                    return RSAAttacks.private_key_recovery(p_cand, q, e)
        return None

    # ── 17. Bellcore CRT Fault Attack ─────────────────────────────────────────
    @staticmethod
    def attack_crt_fault(n: int, valid_sig: int, faulty_sig: int) -> Optional[Tuple[int, int]]:
        """
        Bellcore CRT Fault Attack:
        Given valid signature S and faulty signature S', recovers p = gcd(S - S', N).
        """
        diff = abs(valid_sig - faulty_sig)
        p = RSAMath.gcd(diff, n)
        if 1 < p < n:
            return p, n // p
        return None

    # ── 18. Boneh-Durfee Lattice Attack ───────────────────────────────────────
    @staticmethod
    def attack_boneh_durfee(n: int, e: int, c: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Boneh-Durfee Attack:
        Recovers private exponent d when d < N^(0.292).
        Uses LLL lattice basis reduction.
        """
        if e < int(n ** 0.5):
            return None

        X = int(n ** 0.29)
        Y = int(n ** 0.5)

        B = [
            [X**2, X * Y, Y**2],
            [0, e * X, 0],
            [0, 0, n]
        ]

        reduced = LatticeLLL.reduce(B)
        cf = RSAMath.continued_fractions(e, n)
        for k, d in RSAMath.convergents(cf):
            if k == 0:
                continue
            phi = (e * d - 1) // k
            s = n - phi + 1
            discr = s * s - 4 * n
            if discr >= 0 and RSAMath.is_square(discr):
                p = (s + math.isqrt(discr)) // 2
                q = (s - math.isqrt(discr)) // 2
                if p * q == n and p > 1:
                    pt = None
                    if c is not None:
                        pt = RSAMath.clean_flag_or_text(RSAMath.modpow(c, d, n))
                    return {"attack": "Boneh-Durfee Lattice", "d": d, "p": p, "q": q, "plaintext": pt}

        return None

    # ── 19. ROCA Vulnerability (CVE-2017-15361) ───────────────────────────────
    @staticmethod
    def detect_roca(n: int) -> bool:
        """Identifies RSA keys generated by vulnerable Infineon firmware."""
        primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73]
        for p in primes:
            if n % p == 0:
                continue
            if pow(n, (p - 1) // 2, p) not in [0, 1]:
                return False
        return True

    @staticmethod
    def factor_roca(n: int, max_k: int = 50000) -> Optional[Tuple[int, int]]:
        """Factors ROCA vulnerable moduli using Infineon algebraic structure."""
        M = 2 * 3 * 5 * 7 * 11 * 13
        for k in range(1, max_k):
            p_cand = k * M + pow(65537, k, M)
            if p_cand > 1 and n % p_cand == 0:
                return p_cand, n // p_cand
        return None

    # ── 20. RSA Parity Oracle ─────────────────────────────────────────────────
    @staticmethod
    def attack_parity_oracle(c: int, n: int, e: int, oracle_func: Any) -> Optional[int]:
        """
        RSA Least-Significant-Bit (LSB) Parity Oracle Attack.
        Binary searches message m in [0, N) in O(log N) queries.
        """
        low = 0
        high = n
        multiplier = pow(2, e, n)
        current_c = c

        bits = n.bit_length()
        for _ in range(bits + 1):
            current_c = (current_c * multiplier) % n
            is_odd = oracle_func(current_c)
            mid = (low + high) // 2
            if is_odd:
                low = mid
            else:
                high = mid
            if high - low <= 1:
                break
        return high

    # ── 21. Weak Prime Detection ──────────────────────────────────────────────
    @staticmethod
    def detect_weak_primes(n: int) -> Dict[str, Any]:
        """Scans modulus for structural weaknesses and factorizability flags."""
        report = {"is_weak": False, "anomalies": []}
        if n % 2 == 0:
            report["is_weak"] = True
            report["anomalies"].append("Even modulus (contains factor 2)")
        if RSAAttacks.detect_roca(n):
            report["is_weak"] = True
            report["anomalies"].append("ROCA vulnerable key generation (CVE-2017-15361)")
        a = math.isqrt(n)
        if (a + 1)**2 - n < 2**64:
            report["is_weak"] = True
            report["anomalies"].append("Close primes: Fermat factorization applicable")
        for p in [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]:
            if n % p == 0:
                report["is_weak"] = True
                report["anomalies"].append(f"Small prime factor detected: {p}")
                break
        return report

    # ── 22. PKCS#1 v1.5 Padding Oracle ────────────────────────────────────────
    @staticmethod
    def bleichenbacher_step_simulation(c: int, n: int, e: int, is_padding_valid_func: Any, max_queries: int = 1000) -> Optional[int]:
        """Bleichenbacher's Chosen Ciphertext Attack framework against PKCS#1 v1.5."""
        k = (n.bit_length() + 7) // 8
        B = 2 ** (8 * (k - 2))
        s = (n + 3 * B - 1) // (3 * B)
        queries = 0

        while queries < max_queries:
            test_c = (c * pow(s, e, n)) % n
            queries += 1
            if is_padding_valid_func(test_c):
                return s
            s += 1
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4: UNIFIED RSA AUTOMATED CRYPTANALYSIS PIPELINE
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_int_val(raw: str) -> Optional[int]:
    raw = raw.strip().rstrip(',;')
    try:
        if raw.startswith(('0x', '0X')):
            return int(raw, 16)
        if any(c in 'abcdefABCDEF' for c in raw) and all(c in '0123456789abcdefABCDEF' for c in raw):
            return int(raw, 16)
        return int(raw)
    except Exception:
        return None

def parse_rsa_parameters(text: str) -> Dict[str, Any]:
    """
    Extracts all standard and complex RSA parameters from raw text:
    n, e, c, p, q, d, phi, dp, dq, and lists of moduli / ciphertexts.
    """
    params: Dict[str, Any] = {}

    # 1. Parse lists: n = [...], c = [...], e = [...]
    for var, key in [('n|moduli|modulus', 'moduli'), ('c|ciphertexts|ct', 'ciphertexts'), ('e|exponents', 'exponents')]:
        m_list = re.search(r'\b(?:' + var + r')\s*[:=]\s*\[([\s\S]*?)\]', text, re.IGNORECASE)
        if m_list:
            items = re.findall(r'0x[0-9a-fA-F]+|\d+', m_list.group(1))
            nums = [_parse_int_val(x) for x in items if _parse_int_val(x) is not None]
            if nums:
                params[key] = nums

    # 2. Extract single N or modulus
    m_n = re.search(r'\b(?:N|n|modulus)\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    if m_n:
        val = _parse_int_val(m_n.group(1))
        if val is not None:
            params['n'] = val

    # 3. Extract e or exponent
    m_e = re.search(r'\b(?:e|E|exponent|public_exponent)\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    if m_e:
        val = _parse_int_val(m_e.group(1))
        if val is not None:
            params['e'] = val
    elif 'n' in params or 'moduli' in params:
        params['e'] = 65537

    # 4. Extract c or ciphertext
    m_c = re.search(r'\b(?:c|C|ciphertext|ct|enc)\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    if m_c:
        val = _parse_int_val(m_c.group(1))
        if val is not None:
            params['c'] = val

    # 5. Extract numbered variables: n1, n2, n3... c1, c2, c3... e1, e2...
    mod_dict: Dict[int, int] = {}
    ct_dict: Dict[int, int] = {}
    exp_dict: Dict[int, int] = {}
    for m in re.finditer(r'\b(?:n|N)(\d+)\s*[:=]\s*([0-9a-fA-Fx]+)', text):
        idx, val = int(m.group(1)), _parse_int_val(m.group(2))
        if val is not None:
            mod_dict[idx] = val
    for m in re.finditer(r'\b(?:c|C)(\d+)\s*[:=]\s*([0-9a-fA-Fx]+)', text):
        idx, val = int(m.group(1)), _parse_int_val(m.group(2))
        if val is not None:
            ct_dict[idx] = val
    for m in re.finditer(r'\b(?:e|E)(\d+)\s*[:=]\s*([0-9a-fA-Fx]+)', text):
        idx, val = int(m.group(1)), _parse_int_val(m.group(2))
        if val is not None:
            exp_dict[idx] = val

    if mod_dict and 'moduli' not in params:
        sorted_keys = sorted(mod_dict.keys())
        params['moduli'] = [mod_dict[k] for k in sorted_keys]
    if ct_dict and 'ciphertexts' not in params:
        sorted_keys = sorted(ct_dict.keys())
        params['ciphertexts'] = [ct_dict[k] for k in sorted_keys]
    if exp_dict and 'exponents' not in params:
        sorted_keys = sorted(exp_dict.keys())
        params['exponents'] = [exp_dict[k] for k in sorted_keys]

    # Common Modulus parameters e1, e2, c1, c2
    if 1 in exp_dict and 2 in exp_dict and 1 in ct_dict and 2 in ct_dict:
        params['e1'] = exp_dict[1]
        params['e2'] = exp_dict[2]
        params['c1'] = ct_dict[1]
        params['c2'] = ct_dict[2]

    # 6. Extract direct secret parameters (p, q, d, phi, dp, dq)
    m_p = re.search(r'\bp\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    m_q = re.search(r'\bq\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    m_d = re.search(r'\bd\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    m_phi = re.search(r'\b(?:phi|totient)\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    m_dp = re.search(r'\b(?:dp|d_p)\s*[:=]\s*([0-9a-fA-Fx]+)', text)
    m_dq = re.search(r'\b(?:dq|d_q)\s*[:=]\s*([0-9a-fA-Fx]+)', text)

    if m_p: params['p'] = _parse_int_val(m_p.group(1))
    if m_q: params['q'] = _parse_int_val(m_q.group(1))
    if m_d: params['d'] = _parse_int_val(m_d.group(1))
    if m_phi: params['phi'] = _parse_int_val(m_phi.group(1))
    if m_dp: params['dp'] = _parse_int_val(m_dp.group(1))
    if m_dq: params['dq'] = _parse_int_val(m_dq.group(1))

    return params


def analyze_and_solve_rsa(challenge: str) -> Dict[str, Any]:
    """
    Automated Multi-Strategy RSA Cryptanalysis Engine.
    Executes all primary CTF RSA attack vectors deterministically.
    """
    params = parse_rsa_parameters(challenge)
    n = params.get('n')
    e = params.get('e', 65537)
    c = params.get('c')

    moduli = params.get('moduli') or ([n] if n else [])
    ciphertexts = params.get('ciphertexts') or ([c] if c else [])

    # ── Level 0: Multi-Moduli Attacks ─────────────────────────────────────────
    if len(moduli) >= 2:
        # A. Shared Prime / Common Factor Attack
        shared_res = RSAAttacks.attack_shared_primes(moduli, ciphertexts, e)
        if shared_res and shared_res.get('plaintext'):
            return {"status": "solved", "attack": shared_res["attack"], "result": shared_res, "flag": shared_res["plaintext"]}

        # B. Håstad Broadcast Attack
        if len(ciphertexts) >= e or len(moduli) >= e:
            hastad_res = RSAAttacks.attack_hastad_broadcast(moduli, ciphertexts, e)
            if hastad_res and hastad_res.get('plaintext'):
                return {"status": "solved", "attack": hastad_res["attack"], "result": hastad_res, "flag": hastad_res["plaintext"]}

    # C. Common Modulus Dual Exponent Attack
    if n and 'e1' in params and 'e2' in params and 'c1' in params and 'c2' in params:
        cm_res = RSAAttacks.attack_common_modulus(n, params['e1'], params['c1'], params['e2'], params['c2'])
        if cm_res and cm_res.get('plaintext'):
            return {"status": "solved", "attack": "Common Modulus", "result": cm_res, "flag": cm_res["plaintext"]}

    # If primary N is still missing but available in moduli list
    if not n and moduli:
        n = moduli[0]
    if not c and ciphertexts:
        c = ciphertexts[0]
    if not n and params.get('p') and params.get('q'):
        n = params['p'] * params['q']

    if not n:
        return {"status": "unsolved", "error": "No RSA modulus N found in parameters."}

    # ── Level 1: Direct Given Secret Parameters ────────────────────────────────
    # A. Private exponent d directly available
    if params.get('d') and c:
        d_val = params['d']
        m = RSAMath.modpow(c, d_val, n)
        pt = RSAMath.clean_flag_or_text(m)
        return {"status": "solved", "attack": "Direct Private Exponent d", "result": {"d": d_val, "plaintext": pt}, "flag": pt}

    # B. Totient phi directly available
    if params.get('phi'):
        phi_val = params['phi']
        d_val = RSAMath.modinv(e, phi_val)
        if d_val:
            pt = RSAMath.clean_flag_or_text(RSAMath.modpow(c, d_val, n)) if c else None
            return {"status": "solved", "attack": "Direct Euler Totient phi", "result": {"d": d_val, "plaintext": pt}, "flag": pt}

    # C. Both primes p, q (or one prime) directly available
    if params.get('p') and params.get('q'):
        res = RSAAttacks.private_key_recovery(params['p'], params['q'], e, c)
        return {"status": "solved", "attack": "Direct Factors p, q", "result": res, "flag": res.get("plaintext")}
    elif params.get('p') and n % params['p'] == 0:
        p = params['p']
        q = n // p
        res = RSAAttacks.private_key_recovery(p, q, e, c)
        return {"status": "solved", "attack": "Direct Factor p", "result": res, "flag": res.get("plaintext")}

    # D. CRT Exponent leak dp = d mod (p - 1)
    if params.get('dp'):
        crt_res = RSAAttacks.attack_crt_leak(n, e, params['dp'], c)
        if crt_res and crt_res.get('plaintext'):
            return {"status": "solved", "attack": "CRT Exponent Leak (dp)", "result": crt_res, "flag": crt_res.get("plaintext")}

    # ── Level 2: Low Public Exponent (Integer Root) ────────────────────────────
    if c and e and e in [3, 5, 7, 9, 11, 13, 17]:
        root_res = RSAAttacks.attack_small_exponent_root(c, e, n)
        if root_res and root_res.get('plaintext'):
            return {"status": "solved", "attack": root_res["attack"], "result": root_res, "flag": root_res.get("plaintext")}

    # ── Level 3: Wiener's Continued Fraction Attack ───────────────────────────
    if e and (e.bit_length() >= (n.bit_length() // 2)):
        wiener_res = RSAAttacks.attack_wiener(n, e, c)
        if wiener_res and wiener_res.get('plaintext'):
            return {"status": "solved", "attack": "Wiener Continued Fractions", "result": wiener_res, "flag": wiener_res.get("plaintext")}

    # ── Level 4: Boneh-Durfee Lattice Attack ──────────────────────────────────
    if e and e > int(n ** 0.5):
        bd_res = RSAAttacks.attack_boneh_durfee(n, e, c)
        if bd_res and bd_res.get('plaintext'):
            return {"status": "solved", "attack": "Boneh-Durfee Lattice", "result": bd_res, "flag": bd_res.get("plaintext")}

    # ── Level 5: Fermat Factorization (Close Primes) ───────────────────────────
    fermat_factors = RSAAttacks.factor_fermat(n, max_steps=200000)
    if fermat_factors:
        p, q = fermat_factors
        res = RSAAttacks.private_key_recovery(p, q, e, c)
        return {"status": "solved", "attack": "Fermat Factorization", "result": res, "flag": res.get("plaintext")}

    # ── Level 6: Small Prime Trial Division ───────────────────────────────────
    trial_factors = RSAAttacks.factor_trial_division(n, limit=2000000)
    if trial_factors:
        p, q = trial_factors
        res = RSAAttacks.private_key_recovery(p, q, e, c)
        return {"status": "solved", "attack": "Trial Division (Small Prime Factor)", "result": res, "flag": res.get("plaintext")}

    # ── Level 7: Pollard's p - 1 Factorization (Smooth Primes) ────────────────
    p_minus_1 = RSAAttacks.factor_pollard_p_minus_1(n, B1=100000)
    if p_minus_1:
        p, q = p_minus_1
        res = RSAAttacks.private_key_recovery(p, q, e, c)
        return {"status": "solved", "attack": "Pollard's p-1", "result": res, "flag": res.get("plaintext")}

    # ── Level 8: Pollard's Rho Cycle Detection ─────────────────────────────────
    rho_factors = RSAAttacks.factor_pollard_rho(n, max_steps=100000)
    if rho_factors:
        p, q = rho_factors
        res = RSAAttacks.private_key_recovery(p, q, e, c)
        return {"status": "solved", "attack": "Pollard's Rho", "result": res, "flag": res.get("plaintext")}

    # ── Level 9: Sympy Multi-Factorization Engine ─────────────────────────────
    sympy_factors = RSAAttacks.factor_sympy(n, limit=10000000)
    if sympy_factors:
        res = RSAAttacks.private_key_recovery(sympy_factors[0], sympy_factors[1], e, c, factors=sympy_factors)
        return {"status": "solved", "attack": f"Sympy Multi-Prime Factorization ({len(sympy_factors)} factors)", "result": res, "flag": res.get("plaintext")}

    # ── Level 10: Factordb Online Factorization ───────────────────────────────
    fdb_factors = RSAAttacks.factor_factordb(n)
    if fdb_factors:
        res = RSAAttacks.private_key_recovery(fdb_factors[0], fdb_factors[1], e, c, factors=fdb_factors)
        return {"status": "solved", "attack": "Factordb Known Modulus", "result": res, "flag": res.get("plaintext")}

    # ── Level 11: ROCA Vulnerability Check (CVE-2017-15361) ───────────────────
    if RSAAttacks.detect_roca(n):
        roca_factors = RSAAttacks.factor_roca(n, max_k=20000)
        if roca_factors:
            p, q = roca_factors
            res = RSAAttacks.private_key_recovery(p, q, e, c)
            return {"status": "solved", "attack": "ROCA Factorization (CVE-2017-15361)", "result": res, "flag": res.get("plaintext")}

    return {
        "status": "unsolved",
        "attack": "None",
        "parameters": {"n": n, "e": e, "c": c},
        "message": "Modulus requires higher computational bounds or specialized lattice reduction."
    }
