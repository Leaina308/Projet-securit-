#!/usr/bin/env python3
"""
Projet 4: Stockage sécurisé de mots de passe avec hachage salé et simulation d'attaques
"""

import hashlib
import secrets
import random
import string
import time
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
from collections import defaultdict

@dataclass
class User:
    username: str
    salt: str
    hash_password: str

class PasswordDatabase:
    def __init__(self, use_salt: bool = True):
        self.users: Dict[str, User] = {}
        self.use_salt = use_salt
    
    def add_user(self, username: str, password: str) -> User:
        """Ajoute un utilisateur avec hachage salé"""
        salt = secrets.token_hex(16) if self.use_salt else ""
        
        # Hachage du mot de passe (avec ou sans sel)
        to_hash = password
        if self.use_salt:
            to_hash = salt + password
        
        hash_password = hashlib.sha256(to_hash.encode()).hexdigest()
        
        user = User(username=username, salt=salt, hash_password=hash_password)
        self.users[username] = user
        
        return user
    
    def verify(self, username: str, password: str) -> bool:
        """Vérifie un mot de passe"""
        if username not in self.users:
            return False
        
        user = self.users[username]
        to_hash = password
        if self.use_salt:
            to_hash = user.salt + password
        
        hash_check = hashlib.sha256(to_hash.encode()).hexdigest()
        return hash_check == user.hash_password


class PasswordCracker:
    def __init__(self, db: PasswordDatabase):
        self.db = db
    
    def brute_force(self, target_hash: str, salt: str, max_length: int = 6, 
                    charset: str = 'abcdefghijklmnopqrstuvwxyz') -> Tuple[Optional[str], float]:
        """
        Attaque par force brute
        Retourne (mot_de_passe_trouvé, temps_écoulé)
        """
        start_time = time.time()
        total_attempts = 0
        
        def generate_passwords(current: str = ''):
            nonlocal total_attempts
            
            if len(current) > max_length:
                return None
            
            # Vérifier le mot de passe actuel
            if len(current) > 0:
                total_attempts += 1
                to_hash = salt + current if salt else current
                hash_candidate = hashlib.sha256(to_hash.encode()).hexdigest()
                
                if hash_candidate == target_hash:
                    return current
            
            # Générer la suite
            for c in charset:
                result = generate_passwords(current + c)
                if result is not None:
                    return result
            
            return None
        
        found = generate_passwords()
        elapsed = time.time() - start_time
        
        return found, elapsed, total_attempts
    
    def dictionary_attack(self, target_hash: str, salt: str, 
                          dictionary_file: str = 'rockyou.txt') -> Tuple[Optional[str], float]:
        """
        Attaque par dictionnaire
        """
        start_time = time.time()
        
        try:
            with open(dictionary_file, 'r', encoding='utf-8', errors='ignore') as f:
                for word in f:
                    word = word.strip()
                    to_hash = salt + word if salt else word
                    hash_candidate = hashlib.sha256(to_hash.encode()).hexdigest()
                    
                    if hash_candidate == target_hash:
                        elapsed = time.time() - start_time
                        return word, elapsed
        except FileNotFoundError:
            # Simuler avec une liste par défaut
            default_dict = ['password', '123456', 'admin', 'letmein', 'welcome']
            for word in default_dict:
                to_hash = salt + word if salt else word
                hash_candidate = hashlib.sha256(to_hash.encode()).hexdigest()
                
                if hash_candidate == target_hash:
                    elapsed = time.time() - start_time
                    return word, elapsed
        
        elapsed = time.time() - start_time
        return None, elapsed
    
    def theoretical_cracking_time(self, password_length: int, charset_size: int, 
                                   speed: int = 10**9) -> float:
        """Calcule le temps théorique de cassage en secondes"""
        total_combinations = charset_size ** password_length
        return total_combinations / speed
    
    def generate_report(self, username: str, password: str) -> str:
        """Génère un rapport comparatif avec/sans sel"""
        report = []
        report.append("=" * 60)
        report.append(f"RAPPORT DE VULNÉRABILITÉ: {username}")
        report.append("=" * 60)
        
        # Avec sel
        db_salted = PasswordDatabase(use_salt=True)
        db_salted.add_user(username, password)
        
        # Sans sel
        db_unsalted = PasswordDatabase(use_salt=False)
        db_unsalted.add_user(username, password)
        
        report.append("\n--- AVEC SALAGE ---")
        report.append(f"Sel utilisé: {db_salted.users[username].salt[:16]}...")
        report.append(f"Hash: {db_salted.users[username].hash_password[:32]}...")
        
        # Attaque par dictionnaire (simulée)
        _, time_dict = self.dictionary_attack(
            db_salted.users[username].hash_password,
            db_salted.users[username].salt
        )
        report.append(f"Temps attaque dictionnaire: {time_dict:.2f} secondes")
        
        # Attaque théorique
        theoretical = self.theoretical_cracking_time(len(password), 26, 10**9)
        report.append(f"Temps théorique force brute (26⁶): {theoretical:.2e} secondes")
        
        report.append("\n--- SANS SALAGE ---")
        report.append(f"Hash: {db_unsalted.users[username].hash_password[:32]}...")
        
        # Avec une table arc-en-ciel précalculée
        report.append("Menace: Tables arc-en-ciel précalculées fonctionnent!")
        report.append("Durée: < 1 seconde si le hash est dans une table")
        
        # Attaque dictionnaire
        _, time_dict = self.dictionary_attack(
            db_unsalted.users[username].hash_password,
            ""
        )
        report.append(f"Temps attaque dictionnaire: {time_dict:.2f} secondes")
        
        report.append("\n--- CONCLUSION ---")
        if db_salted.use_salt:
            report.append("✅ Le salage protège efficacement contre:")
            report.append("   • Tables arc-en-ciel précalculées (impossibles)")
            report.append("   • Attaques parallèles (chaque mot de passe a son sel)")
            report.append("⚠️ L'attaque par dictionnaire ou force brute reste possible")
        
        return '\n'.join(report)


# Exemple d'utilisation
if __name__ == "__main__":
    db = PasswordDatabase(use_salt=True)
    
    # Ajout d'utilisateurs
    db.add_user("alice", "monSuperMotDePasse123!")
    db.add_user("bob", "password123")
    
    # Vérification
    print("Alice authentifiée:", db.verify("alice", "monSuperMotDePasse123!"))
    print("Bob authentifié:", db.verify("bob", "password123"))
    
    # Attaque simulée
    cracker = PasswordCracker(db)
    
    # Rapport
    print(cracker.generate_report("alice", "monSuperMotDePasse123!"))