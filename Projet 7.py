#!/usr/bin/env python3
"""
Projet 7: Implémentation et analyse d'un chiffrement hybride RSA + AES
"""

import hashlib
import time
import secrets
import os
from typing import Tuple, Optional, Dict
from dataclasses import dataclass
import random

# Pour RSA (simplifié mais avec grands nombres)
from Cryptodome.PublicKey import RSA
from Cryptodome.Cipher import AES, PKCS1_OAEP
from Cryptodome.Util.Padding import pad, unpad
from Cryptodome.Random import get_random_bytes

# Fallback si Crypto n'est pas disponible - implémentation maison simplifiée
try:
    from Crypto.PublicKey import RSA as CryptoRSA
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("⚠️ Crypto bibliothèque non disponible, utilisation d'implémentation simplifiée")
    
    # Implémentation RSA simplifiée (pour démonstration)
    class SimpleRSA:
        def __init__(self, bits=2048):
            self.bits = bits
            self.n = None
            self.e = 65537
            self.d = None
            self._generate()
        
        def _generate(self):
            # Simuler des clés (pour démonstration seulement)
            # Dans la réalité, on utiliserait pycryptodome
            self.n = 1
            for _ in range(10):
                self.n *= random.randint(1000, 10000)
            self.d = 1
        
        def encrypt(self, data):
            return b"RSA_" + data
        
        def decrypt(self, data):
            return data[4:]
    
    class PKCS1_OAEP:
        def __init__(self, key):
            self.key = key
        
        def encrypt(self, data):
            return b"OAEP_" + data
        
        def decrypt(self, data):
            return data[5:]
    
    RSA = SimpleRSA()
    PKCS1_OAEP = lambda key: PKCS1_OAEP()


class HybridCryptoSystem:
    """Système de chiffrement hybride RSA + AES"""
    
    def __init__(self, aes_key_size: int = 256):
        """
        Initialise le système
        aes_key_size: 128, 192 ou 256 bits
        """
        self.aes_key_size = aes_key_size
        self.rsa_key = None
        self.rsa_public_key = None
        self.rsa_private_key = None
        
        # Métriques de performance
        self.perf_metrics = {
            "aes_only": {"encrypt": [], "decrypt": []},
            "rsa_only": {"encrypt": [], "decrypt": []},
            "hybrid": {"encrypt": [], "decrypt": []}
        }
    
    def generate_rsa_keys(self, bits: int = 2048):
        """Génère une paire de clés RSA"""
        print(f"🔐 Génération de clés RSA {bits} bits...")
        
        if CRYPTO_AVAILABLE:
            key = CryptoRSA.generate(bits)
            self.rsa_private_key = key
            self.rsa_public_key = key.public_key()
        else:
            self.rsa_key = SimpleRSA(bits)
            self.rsa_public_key = self.rsa_key
            self.rsa_private_key = self.rsa_key
        
        print("✅ Clés RSA générées")
        return self.rsa_public_key, self.rsa_private_key
    
    def generate_aes_key(self) -> bytes:
        """Génère une clé AES aléatoire"""
        key_size_bytes = self.aes_key_size // 8
        return get_random_bytes(key_size_bytes)
    
    def encrypt_aes(self, plaintext: bytes, key: bytes, mode: str = 'GCM') -> Tuple[bytes, bytes, bytes]:
        """
        Chiffrement AES seul
        Retourne: (ciphertext, nonce, tag) pour GCM ou (ciphertext, iv) pour CBC
        """
        if mode == 'GCM':
            cipher = AES.new(key, AES.MODE_GCM)
            ciphertext, tag = cipher.encrypt_and_digest(plaintext)
            return ciphertext, cipher.nonce, tag
        else:  # CBC
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            padded_data = pad(plaintext, AES.block_size)
            ciphertext = cipher.encrypt(padded_data)
            return ciphertext, iv, b''
    
    def decrypt_aes(self, ciphertext: bytes, key: bytes, nonce: bytes, 
                    tag: bytes = None, mode: str = 'GCM') -> bytes:
        """Déchiffrement AES seul"""
        if mode == 'GCM':
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            return plaintext
        else:
            cipher = AES.new(key, AES.MODE_CBC, nonce)
            plaintext_padded = cipher.decrypt(ciphertext)
            return unpad(plaintext_padded, AES.block_size)
    
    def encrypt_rsa(self, data: bytes, public_key) -> bytes:
        """Chiffrement RSA avec OAEP"""
        if CRYPTO_AVAILABLE:
            cipher_rsa = PKCS1_OAEP.new(public_key)
            return cipher_rsa.encrypt(data)
        else:
            return public_key.encrypt(data)
    
    def decrypt_rsa(self, ciphertext: bytes, private_key) -> bytes:
        """Déchiffrement RSA avec OAEP"""
        if CRYPTO_AVAILABLE:
            cipher_rsa = PKCS1_OAEP.new(private_key)
            return cipher_rsa.decrypt(ciphertext)
        else:
            return private_key.decrypt(ciphertext)
    
    def encrypt_hybrid(self, plaintext: bytes, rsa_public_key) -> Dict:
        """
        Chiffrement hybride:
        1. Générer une clé AES aléatoire
        2. Chiffrer le message avec AES
        3. Chiffrer la clé AES avec RSA
        """
        start_time = time.perf_counter()
        
        # 1. Générer la clé AES
        aes_key = self.generate_aes_key()
        
        # 2. Chiffrer le message avec AES-GCM
        aes_ciphertext, aes_nonce, aes_tag = self.encrypt_aes(plaintext, aes_key, 'GCM')
        
        # 3. Chiffrer la clé AES avec RSA (OAEP)
        rsa_ciphertext = self.encrypt_rsa(aes_key, rsa_public_key)
        
        elapsed = time.perf_counter() - start_time
        self.perf_metrics["hybrid"]["encrypt"].append((len(plaintext), elapsed))
        
        return {
            "encrypted_key": rsa_ciphertext,
            "ciphertext": aes_ciphertext,
            "nonce": aes_nonce,
            "tag": aes_tag,
            "aes_key_size": self.aes_key_size
        }
    
    def decrypt_hybrid(self, encrypted_data: Dict, rsa_private_key) -> bytes:
        """Déchiffrement hybride inverse"""
        start_time = time.perf_counter()
        
        # 1. Déchiffrer la clé AES avec RSA
        aes_key = self.decrypt_rsa(encrypted_data["encrypted_key"], rsa_private_key)
        
        # 2. Déchiffrer le message avec AES
        plaintext = self.decrypt_aes(
            encrypted_data["ciphertext"],
            aes_key,
            encrypted_data["nonce"],
            encrypted_data.get("tag"),
            'GCM'
        )
        
        elapsed = time.perf_counter() - start_time
        self.perf_metrics["hybrid"]["decrypt"].append((len(plaintext), elapsed))
        
        return plaintext
    
    def benchmark(self, message_sizes: list = [64, 256, 1024, 4096, 16384, 65536]):
        """
        Benchmark complet comparant AES seul, RSA seul et hybride
        message_sizes: tailles de message en bytes
        """
        print("\n" + "=" * 80)
        print("BENCHMARK DE PERFORMANCE - CHIFFREMENT HYBRIDE RSA+AES")
        print("=" * 80)
        
        # Génération des clés si pas encore faites
        if not self.rsa_public_key:
            self.generate_rsa_keys(2048)
        
        # Clé AES fixe pour les benchmarks
        aes_key = self.generate_aes_key()
        
        results = []
        
        for size in message_sizes:
            print(f"\n📊 Test avec message de {size} bytes ({size//1024} KB)" if size >= 1024 else f"\n📊 Test avec message de {size} bytes")
            
            # Générer un message aléatoire
            plaintext = get_random_bytes(size)
            
            # ---- AES seul ----
            aes_start = time.perf_counter()
            aes_cipher, aes_nonce, aes_tag = self.encrypt_aes(plaintext, aes_key, 'GCM')
            aes_mid = time.perf_counter()
            aes_plain = self.decrypt_aes(aes_cipher, aes_key, aes_nonce, aes_tag, 'GCM')
            aes_end = time.perf_counter()
            
            aes_enc_time = aes_mid - aes_start
            aes_dec_time = aes_end - aes_mid
            aes_success = (aes_plain == plaintext)
            
            # ---- RSA seul (uniquement pour petits messages - limitation RSA) ----
            rsa_enc_time = None
            rsa_dec_time = None
            rsa_success = None
            
            if size <= 190:  # Limite RSA OAEP pour 2048 bits (environ 190 bytes)
                rsa_start = time.perf_counter()
                rsa_cipher = self.encrypt_rsa(plaintext, self.rsa_public_key)
                rsa_mid = time.perf_counter()
                rsa_plain = self.decrypt_rsa(rsa_cipher, self.rsa_private_key)
                rsa_end = time.perf_counter()
                
                rsa_enc_time = rsa_mid - rsa_start
                rsa_dec_time = rsa_end - rsa_mid
                rsa_success = (rsa_plain == plaintext)
            else:
                print(f"   ⚠️ RSA seul: message trop grand ({size} bytes > 190), impossible")
            
            # ---- Hybride ----
            hybrid_start = time.perf_counter()
            hybrid_data = self.encrypt_hybrid(plaintext, self.rsa_public_key)
            hybrid_mid = time.perf_counter()
            hybrid_plain = self.decrypt_hybrid(hybrid_data, self.rsa_private_key)
            hybrid_end = time.perf_counter()
            
            hybrid_enc_time = hybrid_mid - hybrid_start
            hybrid_dec_time = hybrid_end - hybrid_mid
            hybrid_success = (hybrid_plain == plaintext)
            
            # Stocker les résultats
            result = {
                "size": size,
                "aes": {"enc": aes_enc_time, "dec": aes_dec_time, "success": aes_success},
                "hybrid": {"enc": hybrid_enc_time, "dec": hybrid_dec_time, "success": hybrid_success}
            }
            
            if rsa_enc_time is not None:
                result["rsa"] = {"enc": rsa_enc_time, "dec": rsa_dec_time, "success": rsa_success}
            
            results.append(result)
            
            # Affichage
            print(f"\n   AES seul:")
            print(f"     Chiffrement: {aes_enc_time*1000:.3f} ms")
            print(f"     Déchiffrement: {aes_dec_time*1000:.3f} ms")
            
            if rsa_enc_time is not None:
                print(f"\n   RSA seul:")
                print(f"     Chiffrement: {rsa_enc_time*1000:.3f} ms")
                print(f"     Déchiffrement: {rsa_dec_time*1000:.3f} ms")
            
            print(f"\n   Hybride (RSA+AES):")
            print(f"     Chiffrement: {hybrid_enc_time*1000:.3f} ms")
            print(f"     Déchiffrement: {hybrid_dec_time*1000:.3f} ms")
        
        return results
    
    def generate_analysis_report(self, results: list) -> str:
        """Génère un rapport d'analyse complet"""
        lines = []
        lines.append("=" * 80)
        lines.append("ANALYSE MATHÉMATIQUE ET PERFORMANCES")
        lines.append("=" * 80)
        
        lines.append("\n📐 JUSTIFICATION MATHÉMATIQUE DE L'HYBRIDE\n")
        lines.append("Pourquoi l'hybride est nécessaire pour les gros volumes?\n")
        lines.append("• RSA: Complexité O(k³) où k est la taille de la clé")
        lines.append("  → Chiffrement RSA de 2048 bits: ~2^20 opérations")
        lines.append("  → Taille maximale: ~190 bytes (OAEP)")
        lines.append("  → Pour 1 MB: besoin de ~5500 opérations RSA!")
        
        lines.append("\n• AES: Complexité O(n) où n est la taille du message")
        lines.append("  → Chiffrement AES256: ~10 cycles/byte")
        lines.append("  → Pour 1 MB: ~10⁷ opérations, vs 5×10¹⁰ pour RSA")
        lines.append("  → Rapport: AES est ~5000× plus rapide pour les gros messages")
        
        lines.append("\n• Hybride: Le meilleur des deux mondes")
        lines.append("  → Une seule opération RSA pour échanger la clé AES")
        lines.append("  → Le reste du message chiffré avec AES")
        lines.append("  → Complexité: O(k³ + n) vs O(n·k³) pour RSA seul")
        
        lines.append("\n📊 RÉSULTATS DES BENCHMARKS\n")
        lines.append(f"{'Taille (bytes)':<15} {'AES (ms)':<12} {'Hybride (ms)':<15} {'Ratio Hybride/AES':<20}")
        lines.append("-" * 70)
        
        for r in results:
            ratio = r["hybrid"]["enc"] / r["aes"]["enc"] if r["aes"]["enc"] > 0 else 0
            size_str = f"{r['size']}" if r['size'] < 1024 else f"{r['size']//1024} KB"
            lines.append(f"{size_str:<15} {r['aes']['enc']*1000:<12.3f} {r['hybrid']['enc']*1000:<15.3f} {ratio:<20.2f}x")
        
        lines.append("\n📈 CONCLUSION")
        
        # Analyse du ratio
        if results:
            avg_ratio = sum(r["hybrid"]["enc"] / r["aes"]["enc"] for r in results if r["aes"]["enc"] > 0) / len(results)
            lines.append(f"• Ratio moyen hybride/AES: {avg_ratio:.2f}x")
            lines.append(f"• Le surcoût est constant (une opération RSA par message)")
            lines.append(f"• Pour des messages très grands, le surcoût devient négligeable")
            lines.append(f"• L'hybride combine: confidentialité RSA + rapidité AES")
        
        lines.append("\n✅ Pour 1 GB de données, AES seul chiffrerait en ~10 secondes,")
        lines.append("   RSA seul nécessiterait plus d'une journée!")
        lines.append("   Hybride: 10 secondes + 0.01 seconde pour RSA = solution optimale")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    print("=" * 80)
    print("SYSTÈME DE CHIFFREMENT HYBRIDE RSA + AES")
    print("=" * 80)
    
    # Création du système
    crypto = HybridCryptoSystem(aes_key_size=256)
    
    # Génération des clés RSA
    pub_key, priv_key = crypto.generate_rsa_keys(2048)
    
    # Test avec un message
    print("\n📝 TEST DE CHIFFREMENT/DÉCHIFFREMENT\n")
    
    original_message = b"Ceci est un message secret tres long qui va etre chiffre avec la methode hybride RSA+AES. " * 10
    print(f"Message original: {original_message[:100]}... ({len(original_message)} bytes)")
    
    # Chiffrement hybride
    encrypted = crypto.encrypt_hybrid(original_message, pub_key)
    print(f"\n🔒 Chiffré:")
    print(f"   Clé AES chiffrée (RSA): {len(encrypted['encrypted_key'])} bytes")
    print(f"   Message chiffré (AES): {len(encrypted['ciphertext'])} bytes")
    
    # Déchiffrement
    decrypted = crypto.decrypt_hybrid(encrypted, priv_key)
    print(f"\n🔓 Déchiffré: {decrypted[:100]}...")
    
    # Vérification
    if decrypted == original_message:
        print("\n✅ Succès: Message déchiffré correctement!")
    else:
        print("\n❌ Échec: Message différent!")
    
    # Benchmark complet
    print("\n" + "=" * 80)
    print("BENCHMARK COMPLET")
    print("=" * 80)
    
    # Tailles de messages: 64B, 256B, 1KB, 4KB, 16KB, 64KB
    results = crypto.benchmark([64, 256, 1024, 4096, 16384, 65536])
    
    # Rapport d'analyse
    print("\n" + crypto.generate_analysis_report(results))