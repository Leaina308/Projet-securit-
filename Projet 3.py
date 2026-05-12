#!/usr/bin/env python3
"""
Projet 3: Chiffrement de Vigenère avec cryptanalyse automatique
"""

import string
from collections import Counter
from typing import List, Tuple, Dict

class VigenereCipher:
    def __init__(self, language='french'):
        self.language = language
        self.freq_french = {
            'a': 0.078, 'b': 0.009, 'c': 0.033, 'd': 0.037, 'e': 0.163,
            'f': 0.011, 'g': 0.010, 'h': 0.010, 'i': 0.064, 'j': 0.003,
            'k': 0.000, 'l': 0.054, 'm': 0.030, 'n': 0.064, 'o': 0.052,
            'p': 0.030, 'q': 0.007, 'r': 0.065, 's': 0.079, 't': 0.072,
            'u': 0.060, 'v': 0.018, 'w': 0.000, 'x': 0.004, 'y': 0.003, 'z': 0.001
        }
    
    def normalize(self, text: str) -> str:
        """Garde seulement les lettres alphabétiques en minuscule"""
        return ''.join(c.lower() for c in text if c.isalpha())
    
    def encrypt(self, plaintext: str, key: str) -> str:
        """Chiffre avec Vigenère"""
        plaintext = self.normalize(plaintext)
        key = self.normalize(key)
        
        if not key:
            return plaintext
        
        result = []
        key_len = len(key)
        
        for i, char in enumerate(plaintext):
            p = ord(char) - ord('a')
            k = ord(key[i % key_len]) - ord('a')
            c = (p + k) % 26
            result.append(chr(c + ord('a')))
        
        return ''.join(result)
    
    def decrypt(self, ciphertext: str, key: str) -> str:
        """Déchiffre avec Vigenère"""
        ciphertext = self.normalize(ciphertext)
        key = self.normalize(key)
        
        if not key:
            return ciphertext
        
        result = []
        key_len = len(key)
        
        for i, char in enumerate(ciphertext):
            c = ord(char) - ord('a')
            k = ord(key[i % key_len]) - ord('a')
            p = (c - k) % 26
            result.append(chr(p + ord('a')))
        
        return ''.join(result)
    
    def index_of_coincidence(self, text: str) -> float:
        """Calcule l'indice de coïncidence"""
        text = self.normalize(text)
        n = len(text)
        
        if n < 2:
            return 0.0
        
        counter = Counter(text)
        ic = sum(count * (count - 1) for count in counter.values()) / (n * (n - 1))
        
        return ic
    
    def estimate_key_length(self, ciphertext: str, max_len: int = 20) -> int:
        """Estime la longueur de la clé par indice de coïncidence"""
        ciphertext = self.normalize(ciphertext)
        best_len = 1
        best_score = float('inf')
        
        for key_len in range(1, min(max_len, len(ciphertext) // 2)):
            cols = [''] * key_len
            for i, char in enumerate(ciphertext):
                cols[i % key_len] += char
            
            avg_ic = sum(self.index_of_coincidence(col) for col in cols) / key_len
            score = abs(avg_ic - 0.078)
            
            if score < best_score:
                best_score = score
                best_len = key_len
        
        return best_len
    
    def find_key_for_column(self, column: str) -> int:
        """Trouve le décalage optimal pour une colonne"""
        best_shift = 0
        best_score = float('inf')
        
        for shift in range(26):
            shifted = ''.join(
                chr(((ord(c) - ord('a') - shift) % 26) + ord('a'))
                for c in column
            )
            
            freq = Counter(shifted)
            total = len(shifted)
            chi2 = 0.0
            
            for letter in string.ascii_lowercase:
                obs = freq.get(letter, 0) / total
                exp = self.freq_french.get(letter, 0.001)
                if exp == 0:   # éviter division par zéro
                    exp = 0.001
                chi2 += ((obs - exp) ** 2) / exp
            
            if chi2 < best_score:
                best_score = chi2
                best_shift = shift
        
        return best_shift
    
    def crack(self, ciphertext: str, max_key_len: int = 20) -> Tuple[str, str, float]:
        """Retrouve la clé et déchiffre le texte"""
        ciphertext = self.normalize(ciphertext)
        
        key_len = self.estimate_key_length(ciphertext, max_key_len)
        
        columns = [''] * key_len
        for i, char in enumerate(ciphertext):
            columns[i % key_len] += char
        
        key_shifts = []
        for col in columns:
            shift = self.find_key_for_column(col)
            key_shifts.append(shift)
        
        key = ''.join(chr(shift + ord('a')) for shift in key_shifts)
        plaintext = self.decrypt(ciphertext, key)
        confidence = self._calculate_confidence(plaintext)
        
        return key, plaintext, confidence
    
    def _calculate_confidence(self, text: str) -> float:
        """Calcule un score de confiance (0-1) pour le texte déchiffré"""
        ic = self.index_of_coincidence(text)
        confidence = max(0, 1 - abs(ic - 0.078) / 0.078)
        return min(1, confidence)


# Exemple d'utilisation
if __name__ == "__main__":
    cipher = VigenereCipher()
    
    plaintext = "bonjour tout le monde comment allez vous aujourdhui"
    key = "secret"
    
    encrypted = cipher.encrypt(plaintext, key)
    decrypted = cipher.decrypt(encrypted, key)
    
    print(f"Texte clair: {plaintext}")
    print(f"Clé: {key}")
    print(f"Chiffré: {encrypted}")
    print(f"Déchiffré: {decrypted}")
    
    print("\n=== Cryptanalyse sans connaître la clé ===")
    found_key, found_text, confidence = cipher.crack(encrypted)
    
    print(f"Clé retrouvée: {found_key}")
    print(f"Score de confiance: {confidence:.2%}")
    print(f"Texte retrouvé: {found_text}")
