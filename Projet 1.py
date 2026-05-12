#!/usr/bin/env python3
"""
Projet 1: Générateur et évaluateur de politique de mots de passe adaptative
"""

import random
import string
import math
import hashlib
import re
from datetime import datetime, timedelta
from typing import List, Tuple, Dict, Optional

class PasswordPolicy:
    def __init__(self, min_length=8, require_upper=True, require_lower=True, 
                 require_digits=True, require_special=True, forbid_weak=True):
        self.min_length = min_length
        self.require_upper = require_upper
        self.require_lower = require_lower
        self.require_digits = require_digits
        self.require_special = require_special
        self.forbid_weak = forbid_weak
        self.weak_passwords = {"password", "123456", "qwerty", "admin", "letmein", "welcome"}
    
    def validate(self, password: str, username: str = "", birthdate: str = "") -> Tuple[bool, List[str]]:
        errors = []
        
        if len(password) < self.min_length:
            errors.append(f"Longueur minimale: {self.min_length}")
        
        if self.require_upper and not any(c.isupper() for c in password):
            errors.append("Doit contenir au moins une majuscule")
        
        if self.require_lower and not any(c.islower() for c in password):
            errors.append("Doit contenir au moins une minuscule")
        
        if self.require_digits and not any(c.isdigit() for c in password):
            errors.append("Doit contenir au moins un chiffre")
        
        if self.require_special and not any(c in string.punctuation for c in password):
            errors.append("Doit contenir au moins un caractère spécial")
        
        if self.forbid_weak and password.lower() in self.weak_passwords:
            errors.append("Mot de passe trop faible ou commun")
        
        # Détection contextuelle
        if username and self.contextual_similarity(password, username) < 3:
            errors.append("Trop similaire au nom d'utilisateur")
        
        if birthdate and self.contextual_similarity(password, birthdate) < 3:
            errors.append("Trop similaire à la date de naissance")
        
        return len(errors) == 0, errors
    
    def contextual_similarity(self, password: str, context: str) -> int:
        """Distance de Levenshtein entre password et context"""
        if not context:
            return float('inf')
        
        m, n = len(password), len(context)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        
        for i in range(m + 1):
            dp[i][0] = i
        for j in range(n + 1):
            dp[0][j] = j
        
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if password[i-1] == context[j-1]:
                    dp[i][j] = dp[i-1][j-1]
                else:
                    dp[i][j] = min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]) + 1
        
        return dp[m][n]


class PasswordGenerator:
    def __init__(self, policy: PasswordPolicy):
        self.policy = policy
    
    def generate(self) -> str:
        """Génère un mot de passe conforme à la politique"""
        charsets = []
        if self.policy.require_lower:
            charsets.append(string.ascii_lowercase)
        if self.policy.require_upper:
            charsets.append(string.ascii_uppercase)
        if self.policy.require_digits:
            charsets.append(string.digits)
        if self.policy.require_special:
            charsets.append(string.punctuation)
        
        all_chars = ''.join(charsets)
        
        while True:
            length = random.randint(self.policy.min_length, self.policy.min_length + 4)
            password = []
            
            # Forcer au moins un caractère de chaque type requis
            for charset in charsets:
                password.append(random.choice(charset))
            
            # Compléter aléatoirement
            for _ in range(length - len(password)):
                password.append(random.choice(all_chars))
            
            random.shuffle(password)
            password = ''.join(password)
            
            valid, _ = self.policy.validate(password)
            if valid:
                return password


class PasswordStrengthEvaluator:
    def __init__(self, cracking_speed: int = 10**9):  # essais/seconde
        self.cracking_speed = cracking_speed
    
    def calculate_entropy(self, password: str) -> float:
        """Calcule l'entropie en bits"""
        charsets_used = []
        if any(c.islower() for c in password):
            charsets_used.append(26)
        if any(c.isupper() for c in password):
            charsets_used.append(26)
        if any(c.isdigit() for c in password):
            charsets_used.append(10)
        if any(c in string.punctuation for c in password):
            charsets_used.append(len(string.punctuation))
        
        if not charsets_used:
            return 0
        
        alphabet_size = sum(charsets_used)
        entropy = len(password) * math.log2(alphabet_size)
        return entropy
    
    def calculate_cracking_time(self, entropy: float) -> float:
        """Temps en secondes"""
        total_combinations = 2 ** entropy
        return total_combinations / self.cracking_speed
    
    def apply_moore_law(self, cracking_time: float, years: int) -> float:
        """Applique la loi de Moore: puissance double tous les 2 ans"""
        speed_increase = 2 ** (years / 2)
        return cracking_time / speed_increase
    
    def evaluate(self, password: str, username: str = "", birthdate: str = "") -> Dict:
        entropy = self.calculate_entropy(password)
        cracking_time = self.calculate_cracking_time(entropy)
        
        return {
            "password": password,
            "length": len(password),
            "entropy_bits": round(entropy, 2),
            "cracking_time_seconds": cracking_time,
            "cracking_time_readable": self._format_time(cracking_time),
            "time_10_years": self._format_time(self.apply_moore_law(cracking_time, 10)),
            "time_20_years": self._format_time(self.apply_moore_law(cracking_time, 20)),
            "strength_level": self._get_strength_level(entropy)
        }
    
    def _format_time(self, seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.1f} secondes"
        elif seconds < 3600:
            return f"{seconds/60:.1f} minutes"
        elif seconds < 86400:
            return f"{seconds/3600:.1f} heures"
        elif seconds < 31536000:
            return f"{seconds/86400:.1f} jours"
        else:
            return f"{seconds/31536000:.2f} années"
    
    def _get_strength_level(self, entropy: float) -> str:
        if entropy < 28:
            return "Très faible"
        elif entropy < 36:
            return "Faible"
        elif entropy < 60:
            return "Moyen"
        elif entropy < 80:
            return "Fort"
        else:
            return "Très fort"


# Exemple d'utilisation
if __name__ == "__main__":
    policy = PasswordPolicy(min_length=10, require_upper=True, require_lower=True,
                            require_digits=True, require_special=True)
    generator = PasswordGenerator(policy)
    evaluator = PasswordStrengthEvaluator(cracking_speed=10**9)
    
    # Générer et évaluer un mot de passe
    password = generator.generate()
    print(f"Mot de passe généré: {password}")
    
    # Validation
    valid, errors = policy.validate(password, username="alice", birthdate="1990")
    print(f"Valide: {valid}")
    if errors:
        print(f"Erreurs: {errors}")
    
    # Évaluation robustesse
    evaluation = evaluator.evaluate(password)
    print("\nÉvaluation de robustesse:")
    for key, value in evaluation.items():
        print(f"  {key}: {value}")