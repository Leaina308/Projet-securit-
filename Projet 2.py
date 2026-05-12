#!/usr/bin/env python3
"""
Projet 2: Chiffrement de César avec analyse fréquentielle et cassage automatique
"""

import string
from collections import Counter
from typing import List, Tuple, Dict

class CaesarCipher:
    def __init__(self, language='french'):
        self.language = language
        # Fréquences théoriques des lettres en français
        self.freq_french = {
            'e': 0.163, 'a': 0.078, 's': 0.079, 't': 0.072, 'r': 0.065,
            'n': 0.064, 'i': 0.064, 'o': 0.052, 'p': 0.030, 'u': 0.060,
            'l': 0.054, 'c': 0.033, 'd': 0.037, 'm': 0.030, 'b': 0.009
        }
        # Fréquences anglaises
        self.freq_english = {
            'e': 0.127, 't': 0.091, 'a': 0.082, 'o': 0.075, 'i': 0.070,
            'n': 0.067, 's': 0.063, 'h': 0.061, 'r': 0.060, 'd': 0.043
        }
        self.freq = self.freq_french if language == 'french' else self.freq_english
        
        # Suppression des accents
        self.accent_map = {
            'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e', 'à': 'a', 'â': 'a',
            'ä': 'a', 'î': 'i', 'ï': 'i', 'ô': 'o', 'ö': 'o', 'ù': 'u',
            'û': 'u', 'ü': 'u', 'ç': 'c'
        }
    
    def normalize(self, text: str) -> str:
        """Supprime les accents et met en minuscule"""
        text = text.lower()
        for accented, unaccented in self.accent_map.items():
            text = text.replace(accented, unaccented)
        return text
    
    def encrypt(self, text: str, shift: int) -> str:
        """Chiffre le texte avec un décalage donné"""
        result = []
        text = self.normalize(text)
        
        for char in text:
            if char in string.ascii_lowercase:
                shifted = (ord(char) - ord('a') + shift) % 26
                result.append(chr(shifted + ord('a')))
            else:
                result.append(char)
        
        return ''.join(result)
    
    def decrypt(self, text: str, shift: int) -> str:
        """Déchiffre le texte avec un décalage donné"""
        return self.encrypt(text, -shift)
    
    def get_letter_frequencies(self, text: str) -> Dict[str, float]:
        """Calcule les fréquences des lettres dans le texte"""
        text = self.normalize(text)
        letters = [c for c in text if c in string.ascii_lowercase]
        
        if not letters:
            return {}
        
        counter = Counter(letters)
        total = len(letters)
        
        return {char: count / total for char, count in counter.items()}
    
    def chi_squared_distance(self, observed: Dict[str, float]) -> float:
        """Calcule la distance du chi-deux entre fréquences observées et théoriques"""
        chi2 = 0.0
        
        for letter in string.ascii_lowercase:
            obs = observed.get(letter, 0.0)
            exp = self.freq.get(letter, 0.01)  # Éviter division par zéro
            
            if obs > 0:
                chi2 += ((obs - exp) ** 2) / exp
        
        return chi2
    
    def crack(self, ciphertext: str) -> List[Tuple[int, float, str]]:
        """Trouve les décalages les plus probables"""
        results = []
        
        for shift in range(26):
            decrypted = self.decrypt(ciphertext, shift)
            observed = self.get_letter_frequencies(decrypted)
            chi2 = self.chi_squared_distance(observed)
            results.append((shift, chi2, decrypted[:100]))  # Afficher début du texte
        
        # Trier par chi2 croissant (meilleur score)
        results.sort(key=lambda x: x[1])
        
        return results[:5]
    
    def display_crack_results(self, results: List[Tuple[int, float, str]]):
        """Affiche les 5 meilleurs décalages"""
        print("\n=== Résultats du cassage automatique (César) ===\n")
        for i, (shift, chi2, preview) in enumerate(results, 1):
            print(f"{i}. Décalage: {shift} (chi² = {chi2:.4f})")
            print(f"   Texte: {preview}...\n")


# Exemple d'utilisation
if __name__ == "__main__":
    cipher = CaesarCipher(language='french')
    
    # Test avec un exemple
    original = "bonjour tout le monde"
    shift = 5
    encrypted = cipher.encrypt(original, shift)
    
    print(f"Original: {original}")
    print(f"Chiffré (shift {shift}): {encrypted}")
    print(f"Déchiffré: {cipher.decrypt(encrypted, shift)}")
    
    # Cassage automatique
    results = cipher.crack(encrypted)
    cipher.display_crack_results(results)