#!/usr/bin/env python3
"""
Projet 5: Simulation de l'attaque de l'homme du milieu (MITM) sur communication non chiffrée
"""

import time
import hashlib
import secrets
from datetime import datetime
from typing import Optional, Tuple, List, Dict
from dataclasses import dataclass, field
from enum import Enum

class CommunicationMode(Enum):
    NORMAL = "normal"
    MITM = "mitm"
    SECURE = "secure"

@dataclass
class Message:
    id: int
    sender: str
    receiver: str
    content: str
    timestamp: float
    nonce: Optional[str] = None
    signature: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "sender": self.sender,
            "receiver": self.receiver,
            "content": self.content,
            "timestamp": self.timestamp,
            "nonce": self.nonce
        }

class SecureChannel:
    """Canal sécurisé avec clé symétrique pré-partagée"""
    
    def __init__(self, key: bytes = None):
        if key is None:
            # Génération d'une clé secrète aléatoire (simulation)
            self.key = secrets.token_bytes(32)
        else:
            self.key = key
    
    def encrypt(self, message: str, nonce: str = None) -> str:
        """Chiffrement simple XOR avec la clé (simulation réaliste)"""
        if nonce:
            key_material = hashlib.sha256(self.key + nonce.encode()).digest()
        else:
            key_material = self.key
        
        # XOR simple pour simuler un chiffrement symétrique
        encrypted = []
        for i, char in enumerate(message):
            key_byte = key_material[i % len(key_material)]
            encrypted_char = chr(ord(char) ^ key_byte)
            encrypted.append(encrypted_char)
        
        return ''.join(encrypted)
    
    def decrypt(self, ciphertext: str, nonce: str = None) -> str:
        """Déchiffrement (identique à encrypt pour XOR)"""
        return self.encrypt(ciphertext, nonce)

class Entity:
    """Entité de base (Alice, Bob ou Mallory)"""
    
    def __init__(self, name: str):
        self.name = name
        self.received_messages: List[Message] = []
        self.sent_messages: List[Message] = []
        self.next_id = 0
        self.secure_channel: Optional[SecureChannel] = None
        self.used_nonces: set = set()
    
    def set_secure_key(self, key: bytes):
        """Définit la clé pour le canal sécurisé"""
        self.secure_channel = SecureChannel(key)
    
    def create_message(self, content: str, receiver: str, use_nonce: bool = False) -> Message:
        """Crée un nouveau message"""
        self.next_id += 1
        nonce = secrets.token_hex(8) if use_nonce else None
        
        msg = Message(
            id=self.next_id,
            sender=self.name,
            receiver=receiver,
            content=content,
            timestamp=time.time(),
            nonce=nonce
        )
        self.sent_messages.append(msg)
        return msg
    
    def receive_message(self, msg: Message, is_secure: bool = False) -> Tuple[bool, str]:
        """Reçoit et traite un message"""
        # Vérification anti-rejeu (nonce)
        if msg.nonce:
            if msg.nonce in self.used_nonces:
                return False, "REJETÉ: Attaque par rejeu détectée (nonce déjà utilisé)"
            self.used_nonces.add(msg.nonce)
        
        original_content = msg.content
        
        # Déchiffrement si nécessaire
        if is_secure and self.secure_channel:
            try:
                decrypted = self.secure_channel.decrypt(msg.content, msg.nonce)
                msg.content = decrypted
            except Exception as e:
                return False, f"Échec déchiffrement: {e}"
        
        self.received_messages.append(msg)
        return True, f"Message reçu: '{msg.content}' (original: '{original_content}')" if is_secure else f"Message reçu: '{msg.content}'"


class Mallory(Entity):
    """Attaquant capable d'intercepter et modifier les messages"""
    
    def __init__(self):
        super().__init__("Mallory")
        self.intercepted_messages: List[Message] = []
        self.modifications_count = 0
    
    def intercept(self, msg: Message, modify: bool = False, modification_type: str = "replace") -> Message:
        """Intercepte et éventuellement modifie un message"""
        self.intercepted_messages.append(msg)
        
        if not modify:
            self._log(f"INTERCEPTION: Message #{msg.id} de {msg.sender} à {msg.receiver} (non modifié)")
            return msg
        
        # Modification du message
        modified_msg = Message(
            id=msg.id,
            sender=msg.sender,
            receiver=msg.receiver,
            content=self._modify_content(msg.content, modification_type),
            timestamp=msg.timestamp,
            nonce=msg.nonce
        )
        
        self.modifications_count += 1
        self._log(f"MODIFICATION: Message #{msg.id} | '{msg.content}' → '{modified_msg.content}'")
        
        return modified_msg
    
    def _modify_content(self, content: str, modification_type: str) -> str:
        """Applique différents types de modification"""
        if modification_type == "replace":
            # Remplacer par un faux message
            return "[FALSIFIÉ PAR MALLORY] " + content[::-1]
        elif modification_type == "invert":
            # Inverser l'ordre des mots
            words = content.split()
            return ' '.join(words[::-1])
        elif modification_type == "number":
            # Modifier un nombre (ex: "100" → "999")
            import re
            return re.sub(r'\d+', lambda m: str(int(m.group()) * 10), content)
        else:
            return content + " (modifié)"
    
    def replay_attack(self, msg: Message) -> Message:
        """Tente une attaque par rejeu (replay)"""
        replay_msg = Message(
            id=msg.id,
            sender=msg.sender,
            receiver=msg.receiver,
            content=msg.content,
            timestamp=time.time(),  # Nouveau timestamp
            nonce=msg.nonce  # Nonce identique!
        )
        self._log(f"REPLAY ATTACK: Rejeu du message #{msg.id} avec même nonce")
        return replay_msg
    
    def _log(self, message: str):
        """Journalisation interne"""
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"[{timestamp}] [MALLORY] {message}")


class MITMSimulator:
    """Simulateur complet d'attaque MITM"""
    
    def __init__(self):
        self.alice = Entity("Alice")
        self.bob = Entity("Bob")
        self.mallory = Mallory()
        self.mode = CommunicationMode.NORMAL
        self.journal: List[Dict] = []
        
        # Clé partagée pour le mode sécurisé
        self.shared_key = secrets.token_bytes(32)
    
    def set_mode(self, mode: CommunicationMode):
        """Change le mode de communication"""
        self.mode = mode
        self._log(f"Mode de communication: {mode.value.upper()}")
        
        if mode == CommunicationMode.SECURE:
            self.alice.set_secure_key(self.shared_key)
            self.bob.set_secure_key(self.shared_key)
            self._log("Clé symétrique partagée établie entre Alice et Bob")
    
    def send_message(self, content: str, use_nonce: bool = False, 
                     mallory_modify: bool = False) -> Tuple[bool, str]:
        """Envoie un message d'Alice à Bob avec la configuration actuelle"""
        
        # 1. Alice crée le message
        use_nonce_effective = use_nonce or self.mode == CommunicationMode.SECURE
        original_msg = self.alice.create_message(content, "Bob", use_nonce_effective)
        
        self._log(f"Alice → envoie: '{content}' (nonce: {original_msg.nonce is not None})")
        
        # 2. Chiffrement pour mode sécurisé
        current_msg = original_msg
        if self.mode == CommunicationMode.SECURE:
            encrypted = self.alice.secure_channel.encrypt(content, original_msg.nonce)
            current_msg.content = encrypted
            self._log(f"Alice → chiffre: '{encrypted[:30]}...'")
        
        # 3. Transmission (avec ou sans MITM)
        if self.mode == CommunicationMode.MITM:
            # Mallory intercepte
            current_msg = self.mallory.intercept(current_msg, modify=mallory_modify)
        
        # 4. Réception par Bob
        is_secure = (self.mode == CommunicationMode.SECURE)
        success, result = self.bob.receive_message(current_msg, is_secure)
        
        # 5. Journalisation
        self._journalize(original_msg, current_msg, success, result, mallory_modify)
        
        return success, result
    
    def simulate_replay_attack(self) -> Tuple[bool, str]:
        """Simule une attaque par rejeu (replay)"""
        self._log("\n=== SIMULATION D'ATTAQUE PAR REJEU ===\n")
        
        # Premier envoi normal avec nonce
        self._log("1. Envoi initial avec nonce...")
        success1, _ = self.send_message("Message important", use_nonce=True)
        
        if not success1:
            return False, "Impossible de simuler le replay"
        
        # Récupération du message intercepté
        if self.mode == CommunicationMode.MITM and self.mallory.intercepted_messages:
            intercepted = self.mallory.intercepted_messages[-1]
            
            # Mallory tente un replay
            self._log("2. Mallory tente l'attaque par rejeu...")
            replay_msg = self.mallory.replay_attack(intercepted)
            
            # Bob reçoit le message rejoué
            is_secure = (self.mode == CommunicationMode.SECURE)
            success, result = self.bob.receive_message(replay_msg, is_secure)
            
            self._journalize_replay(intercepted, replay_msg, success, result)
            
            return success, result
        
        return False, "Aucun message intercepté"
    
    def _journalize(self, original: Message, transmitted: Message, 
                    success: bool, result: str, was_modified: bool):
        """Journalise l'événement"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "mode": self.mode.value,
            "original_sender": original.sender,
            "original_content": original.content,
            "transmitted_content": transmitted.content,
            "was_modified": was_modified,
            "nonce_used": original.nonce is not None,
            "delivery_success": success,
            "delivery_result": result
        }
        self.journal.append(entry)
    
    def _journalize_replay(self, original: Message, replay: Message, 
                           success: bool, result: str):
        """Journalise une attaque par rejeu"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "REPLAY_ATTACK",
            "original_message_id": original.id,
            "original_content": original.content,
            "replay_content": replay.content,
            "nonce_reused": replay.nonce,
            "attack_success": success,
            "detection_result": result
        }
        self.journal.append(entry)
    
    def _log(self, message: str):
        """Log simple"""
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"[{timestamp}] {message}")
    
    def generate_report(self) -> str:
        """Génère un rapport complet de la simulation"""
        lines = []
        lines.append("=" * 70)
        lines.append("RAPPORT DE SIMULATION MITM")
        lines.append("=" * 70)
        
        lines.append(f"\n🔧 CONFIGURATION")
        lines.append(f"  Mode final: {self.mode.value}")
        lines.append(f"  Messages interceptés: {len(self.mallory.intercepted_messages)}")
        lines.append(f"  Messages modifiés: {self.mallory.modifications_count}")
        
        lines.append(f"\n📋 JOURNAL DES ÉVÉNEMENTS")
        lines.append("-" * 70)
        
        for entry in self.journal:
            if "event_type" in entry and entry["event_type"] == "REPLAY_ATTACK":
                lines.append(f"\n⚠️ ATTAQUE PAR REJEU")
                lines.append(f"   Rejeu du message: '{entry['original_content'][:50]}'")
                lines.append(f"   Résultat: {entry['detection_result']}")
                if "nonce" in entry['detection_result'].lower():
                    lines.append("   ✅ Protection par nonce active")
            else:
                status = "✅" if entry["delivery_success"] else "❌"
                lines.append(f"\n{status} Message de {entry['original_sender']}")
                lines.append(f"   Original: '{entry['original_content']}'")
                if entry["was_modified"]:
                    lines.append(f"   Transmis: '{entry['transmitted_content']}' ⚠️ MODIFIÉ")
                lines.append(f"   Résultat: {entry['delivery_result']}")
        
        lines.append(f"\n📊 CONCLUSION")
        if self.mode == CommunicationMode.NORMAL:
            lines.append("  ❌ Mode NON sécurisé: vulnérable aux attaques MITM")
        elif self.mode == CommunicationMode.MITM:
            lines.append("  ⚠️ Mode MITM actif: Mallory peut intercepter et modifier")
        else:
            lines.append("  ✅ Mode SÉCURISÉ: chiffrement + nonces protègent les communications")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    simulator = MITMSimulator()
    
    print("=" * 70)
    print("SIMULATION D'ATTAQUE DE L'HOMME DU MILIEU (MITM)")
    print("=" * 70)
    
    # 1. Mode normal (sans protection)
    print("\n\n📡 MODE NORMAL - Communication non chiffrée\n")
    simulator.set_mode(CommunicationMode.NORMAL)
    simulator.send_message("Bonjour Bob, le montant est de 100 euros")
    simulator.send_message("Je te confirme la transaction #1234")
    
    # 2. Mode MITM avec modification
    print("\n\n🎭 MODE MITM - Avec interception et modification\n")
    simulator.set_mode(CommunicationMode.MITM)
    simulator.send_message("Virement de 1000 euros vers le compte FR76...", mallory_modify=True)
    
    # 3. Mode sécurisé
    print("\n\n🔒 MODE SÉCURISÉ - Chiffrement et nonces\n")
    simulator.set_mode(CommunicationMode.SECURE)
    simulator.send_message("Message secret: les serveurs sont vulnérables")
    
    # 4. Attaque par rejeu (replay)
    print("\n\n🔄 TEST ATTAQUE PAR REJEU\n")
    simulator.set_mode(CommunicationMode.MITM)
    simulator.send_message("Message de test pour replay", use_nonce=True)
    success, result = simulator.simulate_replay_attack()
    
    print(f"\nRésultat attaque par rejeu: {result}")
    
    # Rapport final
    print("\n" + simulator.generate_report())