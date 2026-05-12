#!/usr/bin/env python3
"""
Projet 8: Authentification multi-facteurs (MFA) avec TOTP et codes de secours
"""

import hashlib
import hmac
import secrets
import time
import base64
import struct
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field

@dataclass
class UserMFA:
    username: str
    password_hash: str
    salt: str
    totp_secret: str
    backup_codes: List[str]  # stocker les hachés en réalité
    used_totps: List[str] = field(default_factory=list)

class TOTP:
    def __init__(self, secret: str, digits: int = 6, interval: int = 30):
        self.secret = secret
        self.digits = digits
        self.interval = interval
    
    def _int_to_bytes(self, value: int) -> bytes:
        return struct.pack('>Q', value)
    
    def _hmac_sha1(self, counter: int) -> bytes:
        counter_bytes = self._int_to_bytes(counter)
        return hmac.new(self.secret.encode(), counter_bytes, hashlib.sha1).digest()
    
    def _dynamic_truncation(self, hmac_hash: bytes) -> int:
        offset = hmac_hash[-1] & 0x0F
        code = ((hmac_hash[offset] & 0x7F) << 24) | \
               ((hmac_hash[offset + 1] & 0xFF) << 16) | \
               ((hmac_hash[offset + 2] & 0xFF) << 8) | \
               (hmac_hash[offset + 3] & 0xFF)
        return code % (10 ** self.digits)
    
    def generate(self, timestamp: Optional[int] = None) -> int:
        """Génère un code TOTP"""
        if timestamp is None:
            timestamp = int(time.time())
        counter = timestamp // self.interval
        hmac_hash = self._hmac_sha1(counter)
        return self._dynamic_truncation(hmac_hash)
    
    def verify(self, code: int, tolerance: int = 1) -> bool:
        """Vérifie un code avec tolérance temporelle"""
        current_time = int(time.time())
        
        for dt in range(-tolerance, tolerance + 1):
            timestamp = current_time + (dt * self.interval)
            if self.generate(timestamp) == code:
                return True
        return False
    
    def time_remaining(self) -> int:
        """Temps restant avant le prochain code"""
        current = int(time.time())
        return self.interval - (current % self.interval)


class MFASystem:
    def __init__(self):
        self.users: Dict[str, UserMFA] = {}
        self.audit_log: List[Dict] = []
    
    def _hash_password(self, password: str, salt: str) -> str:
        """Hache un mot de passe avec sel"""
        return hashlib.sha256((salt + password).encode()).hexdigest()
    
    def _generate_backup_codes(self, count: int = 10) -> List[str]:
        """Génère des codes de secours à usage unique"""
        codes = []
        for _ in range(count):
            code = secrets.token_hex(4).upper()
            codes.append(code)
        return codes
    
    def register(self, username: str, password: str) -> Dict:
        """Enregistre un utilisateur avec MFA"""
        # Génération
        salt = secrets.token_hex(16)
        password_hash = self._hash_password(password, salt)
        totp_secret = secrets.token_hex(20)
        backup_codes = self._generate_backup_codes()
        
        # Stockage sécurisé des backup codes (hachés)
        backup_codes_hashed = [
            hashlib.sha256(code.encode()).hexdigest()
            for code in backup_codes
        ]
        
        user = UserMFA(
            username=username,
            password_hash=password_hash,
            salt=salt,
            totp_secret=totp_secret,
            backup_codes=backup_codes_hashed
        )
        
        self.users[username] = user
        
        return {
            "totp_secret": totp_secret,
            "backup_codes": backup_codes
        }
    
    def verify_password(self, username: str, password: str) -> bool:
        """Vérifie le mot de passe (facteur 1)"""
        if username not in self.users:
            return False
        
        user = self.users[username]
        hash_check = self._hash_password(password, user.salt)
        return hash_check == user.password_hash
    
    def verify_totp(self, username: str, code: int, tolerance: int = 1) -> bool:
        """Vérifie le code TOTP (facteur 2) avec anti-rejeu"""
        if username not in self.users:
            return False
        
        user = self.users[username]
        totp = TOTP(user.totp_secret)
        
        # Anti-rejeu: vérifier que le code n'a pas déjà été utilisé
        code_str = str(code)
        if code_str in user.used_totps:
            self._log(username, "TOTP_REUSE", False)
            return False
        
        # Vérification avec tolérance
        if totp.verify(code, tolerance):
            user.used_totps.append(code_str)
            # Limiter la taille de la liste
            if len(user.used_totps) > 100:
                user.used_totps.pop(0)
            return True
        
        return False
    
    def verify_backup_code(self, username: str, code: str) -> bool:
        """Vérifie un code de secours (usage unique)"""
        if username not in self.users:
            return False
        
        user = self.users[username]
        code_hash = hashlib.sha256(code.encode()).hexdigest()
        
        if code_hash in user.backup_codes:
            user.backup_codes.remove(code_hash)
            self._log(username, "BACKUP_CODE_USED", True)
            return True
        
        return False
    
    def authenticate(self, username: str, password: str, 
                     otp_or_backup: str) -> Tuple[bool, str]:
        """Authentification complète"""
        # Facteur 1: mot de passe
        if not self.verify_password(username, password):
            self._log(username, "LOGIN_FAILED", False, reason="Invalid password")
            return False, "Mot de passe incorrect"
        
        # Facteur 2: TOTP ou backup
        if otp_or_backup.isdigit():
            if self.verify_totp(username, int(otp_or_backup)):
                self._log(username, "LOGIN_SUCCESS", True, factor="TOTP")
                return True, "Authentification réussie"
            else:
                self._log(username, "LOGIN_FAILED", False, reason="Invalid TOTP")
                return False, "Code TOTP invalide"
        else:
            if self.verify_backup_code(username, otp_or_backup):
                self._log(username, "LOGIN_SUCCESS", True, factor="BACKUP")
                return True, "Authentification réussie via code secours"
            else:
                self._log(username, "LOGIN_FAILED", False, reason="Invalid backup code")
                return False, "Code secours invalide"
    
    def get_totp_info(self, username: str) -> Optional[Dict]:
        """Informations sur le TOTP pour l'utilisateur"""
        if username not in self.users:
            return None
        
        user = self.users[username]
        totp = TOTP(user.totp_secret)
        current_code = totp.generate()
        time_remaining = totp.time_remaining()
        
        return {
            "current_code": current_code,
            "time_remaining": time_remaining,
            "next_code_in": time_remaining
        }
    
    def _log(self, username: str, event: str, success: bool, **kwargs):
        """Journalisation des événements"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "username": username,
            "event": event,
            "success": success,
            **kwargs
        }
        self.audit_log.append(log_entry)
        
        # Affichage en temps réel
        status = "SUCCÈS" if success else "ÉCHEC"
        print(f"[{log_entry['timestamp']}] {username} - {event}: {status}")
    
    def show_audit(self, limit: int = 20):
        """Affiche le journal d'audit"""
        print("\n=== JOURNAL D'AUDIT ===\n")
        for entry in self.audit_log[-limit:]:
            print(f"{entry['timestamp']} | {entry['username']} | {entry['event']} | {'✅' if entry['success'] else '❌'}")
            if 'reason' in entry:
                print(f"    Raison: {entry['reason']}")


# Exemple d'utilisation
if __name__ == "__main__":
    mfa = MFASystem()
    
    # Enregistrement
    registration = mfa.register("alice", "MonMotDePasse123!")
    print(f"Alice enregistrée!")
    print(f"Secret TOTP: {registration['totp_secret']}")
    print(f"Codes secours: {registration['backup_codes']}")
    
    # Simuler un intervalle de 30s
    totp = TOTP(registration['totp_secret'])
    code = totp.generate()
    print(f"\nCode TOTP actuel: {code}")
    print(f"Code suivant dans: {totp.time_remaining()} secondes")
    
    # Authentification
    success, message = mfa.authenticate("alice", "MonMotDePasse123!", str(code))
    print(f"\nAuthentification: {message}")
    
    # Test avec code secours
    backup_code = registration['backup_codes'][0]
    success, message = mfa.authenticate("alice", "MonMotDePasse123!", backup_code)
    print(f"Authentification secours: {message}")
    
    # Journal d'audit
    mfa.show_audit()
    
    # Information TOTP
    info = mfa.get_totp_info("alice")
    if info:
        print(f"\nCode TOTP: {info['current_code']}")
        print(f"Rafraîchissement dans: {info['time_remaining']}s")