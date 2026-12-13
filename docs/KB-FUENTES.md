# KB-FUENTES — fuentes verificadas para `kb/algorithms.yaml`

**Fecha de verificación: 16/11/2026.** Todo lo de este fichero se comprobó ese día en la fuente oficial (csrc.nist.gov, nvlpubs.nist.gov, rfc-editor.org, datatracker.ietf.org). Lo que no aparece aquí está **sin verificar**.

URL base: `https://csrc.nist.gov/pubs/<ruta>` · `https://www.rfc-editor.org/rfc/rfcNNNN`

## Transición post-cuántica (lo que fija las fechas)

**NIST IR 8547 (final), «Transition to Post-Quantum Cryptography Standards», 27/10/2026** — `ir/8547/final`, PDF `https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf`. El borrador de 12/11/2024 figura como retirado. Leído en el PDF:

| Familia | Parámetros | Transición |
|---|---|---|
| ECDSA (FIPS 186) | ≥ 112 bits de seguridad clásica | Depreciado después de 2030 · prohibido después de 2035 |
| EdDSA (FIPS 186) | ≥ 128 bits | Ídem |
| RSA firma (FIPS 186) | ≥ 112 bits | Ídem |
| DH y MQV de cuerpo finito (SP 800-56A) | ≥ 112 bits | Ídem |
| DH y MQV de curva elíptica (SP 800-56A) | ≥ 112 bits | Ídem |
| RSA establecimiento de claves (SP 800-56B) | ≥ 112 bits | Ídem |

Otros puntos leídos en el PDF:
- Sustituye la previsión de SP 800-57 de prohibir los esquemas de 112 bits el 01/01/2031.
- Simétricos de 112 bits: prohibidos en 2030. SHA-1: depreciado, prohibido en módulos validados FIPS después de 2030.
- **AES-128 se considera Categoría 1 de seguridad PQC**; AES-192 categoría 3; AES-256 categoría 5. NIST no exige abandonar AES-128.
- ML-KEM es el único KEM post-cuántico aprobado; NIST recomienda **ML-KEM-768** por defecto. HQC seleccionado, pendiente de publicación.
- Un intercambio híbrido es validable FIPS 140 si al menos una entrada viene de un esquema aprobado.
- Agencias federales de EE. UU. (EO 14412, OMB M-26-15): establecimiento de claves PQC a 31/12/2030, firmas a 31/12/2031, TLS 1.3 a 02/01/2030. **Solo aplica a ese ámbito.**

## Publicaciones NIST

| Documento | Ruta | Fecha | Estado |
|---|---|---|---|
| FIPS 203 (ML-KEM) | `fips/203/final` | 13/08/2024 | Final |
| FIPS 204 (ML-DSA) | `fips/204/final` | 13/08/2024 | Final |
| FIPS 205 (SLH-DSA) | `fips/205/final` | 13/08/2024 | Final |
| FIPS 206 (FN-DSA) | — | — | **Sin página en CSRC** (`ipd` y `final` dan 404): no citar como publicado |
| FIPS 186-5 (DSS) | `fips/186-5/final` | 03/02/2023 | Final |
| FIPS 197 (AES) | `fips/197/final` | 09/05/2023 | Final |
| FIPS 180-4 (SHA-1/SHA-2) | `fips/180-4/upd1/final` | 04/08/2015 | Final |
| FIPS 202 (SHA-3) | `fips/202/final` | 04/08/2015 | Final |
| FIPS 198-1 (HMAC) | `fips/198-1/final` | 16/07/2008 | Final |
| SP 800-131A Rev. 2 | `sp/800/131/a/r2/final` | 21/03/2019 | Final (vigente) |
| SP 800-131A Rev. 3 | `sp/800/131/a/r3/ipd` | 21/10/2024 | **Borrador**; no hay final |
| SP 800-57 Parte 1 Rev. 5 | `sp/800/57/pt1/r5/final` | 04/05/2020 | Final (vigente) |
| SP 800-57 Parte 1 Rev. 6 | `sp/800/57/pt1/r6/ipd` | 05/12/2025 | **Borrador** |
| SP 800-227 (KEM) | `sp/800/227/final` | 18/09/2025 | Final |
| SP 800-208 (LMS/XMSS) | `sp/800/208/final` | 29/10/2020 | Final |
| SP 800-56A Rev. 3 | `sp/800/56/a/r3/final` | 16/04/2018 | Final |
| SP 800-56B Rev. 2 | `sp/800/56/b/r2/final` | 21/03/2019 | Final |
| SP 800-38A (modos) | `sp/800/38/a/final` | 01/12/2001 | Final |
| SP 800-38D (GCM) | `sp/800/38/d/final` | 28/11/2007 | Final |
| SP 800-132 (PBKDF) | `sp/800/132/final` | 22/12/2010 | Final |
| SP 800-108 Rev. 1 (KDF) | `sp/800/108/r1/upd1/final` | 02/02/2024 | Final |
| SP 800-185 (cSHAKE, KMAC) | `sp/800/185/final` | 22/12/2016 | Final |
| SP 800-90A Rev. 1 (DRBG) | `sp/800/90/a/r1/final` | 24/06/2015 | Final |
| SP 800-232 (Ascon) | `sp/800/232/final` | 13/08/2025 | Final |
| SP 800-52 Rev. 2 (TLS) | `sp/800/52/r2/final` | 29/08/2019 | Final |
| SP 800-63B-4 (autenticación) | `sp/800/63/b/4/final` | 31/07/2025 | Final |
| SP 800-67 Rev. 2 (3DES) | `sp/800/67/r2/final` | 17/11/2017 | **Retirado** |

## RFC (IETF)

| RFC | Título | Fecha | Uso en la KB |
|---|---|---|---|
| 6151 | Updated Security Considerations for MD5 and HMAC-MD5 | 03/2011 | MD5 |
| 6194 | Security Considerations for SHA-0 and SHA-1 | 03/2011 | SHA-1 |
| 9155 | Deprecating MD5 and SHA-1 Signature Hashes in TLS 1.2 | 12/2021 | MD5/SHA-1 en firmas |
| 7465 | Prohibiting RC4 Cipher Suites | 02/2015 | RC4 |
| 8758 | Deprecating RC4 in SSH | 04/2020 | RC4 en SSH |
| 6176 | Prohibiting SSL 2.0 | 03/2011 | SSLv2 |
| 7568 | Deprecating SSL 3.0 | 06/2015 | SSLv3 |
| 8996 | Deprecating TLS 1.0 and TLS 1.1 | 03/2021 | TLS 1.0/1.1 |
| 5246 | TLS 1.2 | 08/2008 | TLS 1.2 (obsoleto por 8446 y 9846) |
| 8446 | TLS 1.3 | 08/2018 | TLS 1.3 (**obsoleto por RFC 9846**) |
| 9846 | TLS 1.3 | 07/2026 | TLS 1.3 vigente |
| 9954 | Hybrid Key Exchange in TLS 1.3 | 07/2026 | Diseño híbrido TLS |
| 10024 | PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3 | 08/2026 | Grupos híbridos ECDHE + ML-KEM |
| 10042 | PQ/T Hybrid Key Exchange with ML-KEM for SSH | 08/2026 | KEX híbrido SSH |
| 9142 | KEX Method Updates and Recommendations for SSH | 01/2022 | KEX SSH |
| 8270 | SSH Minimum DH Modulus 2048 Bits | 12/2017 | DH en SSH |
| 4253 | SSH Transport Layer Protocol | 01/2006 | SSH |
| 4432 | RSA Key Exchange for SSH | 03/2006 | KEX RSA en SSH |
| 8017 | PKCS #1 v2.2 | 11/2016 | RSA, PKCS#1 v1.5, OAEP, PSS |
| 8032 | EdDSA | 01/2017 | Ed25519/Ed448 |
| 7748 | Elliptic Curves for Security | 01/2016 | X25519/X448 |
| 8439 | ChaCha20 and Poly1305 | 06/2018 | ChaCha20-Poly1305 |
| 7693 | BLAKE2 | 11/2015 | BLAKE2 |
| 2104 | HMAC | 02/1997 | HMAC |
| 5869 | HKDF | 05/2010 | HKDF |
| 8018 | PKCS #5 v2.1 | 01/2017 | PBKDF2 |
| 7914 | scrypt | 08/2016 | scrypt |
| 9106 | Argon2 | 09/2021 | Argon2id |
| 7518 | JSON Web Algorithms | 05/2015 | JWT `alg` |
| 8725 | JWT Best Current Practices | 02/2020 | JWT |

## Segunda pasada (16/11/2026): afirmaciones leídas en el texto

| Fuente | Afirmación comprobada |
|---|---|
| SP 800-131A Rev. 2 (PDF) | TDEA de tres claves prohibido para cifrar después del 31/12/2023; RSA y DH prohibidos por debajo de 2048 bits; curvas con len(n) < 224 prohibidas; relleno PKCS1-v1_5 prohibido para transporte de claves después de 2023; Dual_EC_DRBG prohibido. |
| SP 800-57 Parte 1 Rev. 5 (PDF), tabla 2 | k=1024 → 80 bits; 2048 → 112; 3072 → 128; 7680 → 192; 15360 → 256. |
| FIPS 186-5 (PDF) | «This standard no longer approves the DSA for digital signature generation». |
| FIPS 46-3 | Retirado. |
| IR 8547 final, tablas 3, 5, 6 y 8 | ML-DSA-44/65/87 = categorías 2/3/5; ML-KEM-512/768/1024 = 1/3/5; SHA-1 < 80 bits de colisión; SHA-224 = 112; SHA-256 = 128. §2: NIST está elaborando un FIPS derivado de Falcon. |
| SP 800-56C Rev. 2 (PDF) | Cita RFC 5869 como versión del procedimiento de extracción y expansión. |
| RFC 10024 | Define X25519MLKEM768, SecP256r1MLKEM768 y SecP384r1MLKEM1024. |
| RFC 10042 | Define mlkem768nistp256-sha256, mlkem1024nistp384-sha384 y mlkem768x25519-sha256. |
| RFC 9941 (04/2026) | sntrup761x25519-sha512 para SSH. |
| RFC 9142, §4 | group1-sha1 SHOULD NOT; group14-sha1 MAY; group-exchange-sha1 SHOULD NOT; rsa1024-sha1 MUST NOT (80 bits); group14-sha256 MUST; curve25519-sha256 SHOULD. |
| RFC 9325, §3.1.1 y §4.1 | MUST NOT SSLv2, SSLv3, TLS 1.0, TLS 1.1, NULL, RC4 ni menos de 112 bits; SHOULD NOT RSA estático; DH de al menos 2048 bits; §7.1 validación del nombre del host. |
| RFC 7518, §3.2 | La clave de HS256 debe tener al menos el tamaño de la salida del hash (256 bits). |
| RFC 8725 | Las bibliotecas no deben aceptar `none` salvo petición explícita. |
| RFC 8017, §7 | RSAES-PKCS1-v1_5 se mantiene solo por compatibilidad. |
| RFC 8332 | ssh-rsa usa SHA-1 y ssh-dss DSA de 1024 bits con SHA-1. |
| RFC 6151 | «MD5 is no longer acceptable where collision resistance is required»; no usar HMAC-MD5 en diseños nuevos. |
| RFC 6149, 6150, 7366, 8731, 8268, 5656 | Título y fecha. |
| NVD CVE-2016-6329 | Sweet32 sobre cifrados de bloque de 64 bits (Blowfish-CBC). |
| OWASP Password Storage Cheat Sheet | Argon2id (19 MiB, 2 iteraciones, paralelismo 1); bcrypt con coste ≥ 10; PBKDF2-HMAC-SHA256 con 600 000 iteraciones. |
| Documentación de Python, `random` | «should not be used for security purposes». |
| MDN, `Math.random()` | No proporciona aleatorios criptográficamente seguros. |
| CycloneDX 1.6 | Esquema JSON oficial descargado del repositorio `CycloneDX/specification` (rama 1.6) e incluido en el paquete. |

## Sin verificar

- Secciones exactas citadas en las notas de la KB para RFC 8725 (§2.1, §3.1, §3.2, §3.5), RFC 9325 §4.4, SP 800-38A §6.1/§6.2 y SP 800-132 §5.2: la afirmación está comprobada, el número de sección no.
