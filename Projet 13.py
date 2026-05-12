#!/usr/bin/env python3
"""
Projet 13: Cryptosystème hybride authentifié avec échange de clés Diffie-Hellman
"""

import hashlib
import hmac
import secrets
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from typing import Tuple, Dict, Optional, List
from dataclasses import dataclass
from datetime import datetime

@dataclass
class Message:
    sender: str
    receiver: str
    sequence: int
    timestamp: float
    ciphertext: bytes
    tag: bytes
    signature: bytes

class DiffieHellman:
    """Échange de clé Diffie-Hellman"""
    def __init__(self, p: int = None, g: int = 2):
        # Utiliser un nombre premier standard (2048 bits)
        self.p = p or int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
        self.g = g
    
    def generate_private_key(self) -> int:
        """Génère une clé privée (exposant secret)"""
        return secrets.randbelow(self.p - 2) + 1
    
    def compute_public_key(self, private: int) -> int:
        """Calcule la clé publique: g^a mod p"""
        return pow(self.g, private, self.p)
    
    def compute_shared_secret(self, private: int, other_public: int) -> int:
        """Calcule le secret partagé: other^private mod p"""
        return pow(other_public, private, self.p)

class RSAKeyManager:
    """Gestionnaire de clés RSA pour signatures"""
    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        """Génère une paire de clés RSA (privée, publique)"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return private_pem, public_pem
    
    @staticmethod
    def sign(message: bytes, private_pem: bytes) -> bytes:
        """Signe un message avec la clé privée RSA"""
        private_key = serialization.load_pem_private_key(
            private_pem, password=None, backend=default_backend()
        )
        
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return signature
    
    @staticmethod
    def verify(message: bytes, signature: bytes, public_pem: bytes) -> bool:
        """Vérifie une signature RSA"""
        try:
            public_key = serialization.load_pem_public_key(public_pem, backend=default_backend())
            public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

class HKDF:
    """Key Derivation Function"""
    @staticmethod
    def derive(secret: int, salt: bytes, length: int = 32) -> bytes:
        """Dérive une clé à partir du secret partagé"""
        secret_bytes = secret.to_bytes((secret.bit_length() + 7) // 8, 'big')
        
        # Simple HKDF
        prk = hmac.new(salt, secret_bytes, hashlib.sha256).digest()
        
        info = b"session_key"
        t = b""
        okm = b""
        
        for i in range(1, (length + 31) // 32 + 1):
            t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
            okm += t
        
        return okm[:length]

class SecureChannel:
    """Canal sécurisé avec AES-GCM, signatures et anti-rejeu"""
    
    def __init__(self, name: str):
        self.name = name
        self.rsa_private = None
        self.rsa_public = None
        self.dh_private = None
        self.dh_public = None
        self.shared_secret = None
        self.session_key = None
        self.peer_public_key = None
        self.sequence_send = 0
        self.sequence_recv = 0
        self.received_sequences: Dict[str, List[int]] = {}
        self.authenticated = False
    
    def init_rsa(self):
        """Initialise la paire de clés RSA"""
        self.rsa_private, self.rsa_public = RSAKeyManager.generate_keypair()
    
    def init_dh(self):
        """Initialise Diffie-Hellman"""
        dh = DiffieHellman()
        self.dh_private = dh.generate_private_key()
        self.dh_public = dh.compute_public_key(self.dh_private)
        return self.dh_public
    
    def complete_dh(self, other_public: int):
        """Complète l'échange DH et dérive la clé de session"""
        dh = DiffieHellman()
        self.shared_secret = dh.compute_shared_secret(self.dh_private, other_public)
        
        # Dériver la clé de session avec HKDF
        salt = secrets.token_bytes(16)
        self.session_key = HKDF.derive(self.shared_secret, salt, 32)
        self.authenticated = True
    
    def get_public_key(self) -> bytes:
        """Retourne la clé publique RSA"""
        return self.rsa_public
    
    def set_peer_public_key(self, public_pem: bytes):
        """Définit la clé publique du pair"""
        self.peer_public_key = public_pem
    
    def encrypt(self, plaintext: str) -> Tuple[bytes, bytes]:
        """Chiffre avec AES-GCM"""
        if not self.session_key:
            raise ValueError("Session non établie")
        
        # Générer un nonce (compteur pour éviter rejeu)
        nonce = self.sequence_send.to_bytes(12, 'big')
        
        cipher = Cipher(
            algorithms.AES(self.session_key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        
        ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
        
        self.sequence_send += 1
        
        return ciphertext, encryptor.tag
    
    def decrypt(self, ciphertext: bytes, tag: bytes, sequence: int) -> str:
        """Déchiffre avec AES-GCM et vérifie l'ordre"""
        if not self.session_key:
            raise ValueError("Session non établie")
        
        # Vérifier anti-rejeu
        if sequence <= self.sequence_recv:
            raise ValueError("Rejeu détecté: séquence déjà reçue")
        
        nonce = sequence.to_bytes(12, 'big')
        
        cipher = Cipher(
            algorithms.AES(self.session_key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        self.sequence_recv = sequence
        
        return plaintext.decode()
    
    def send_message(self, receiver: str, plaintext: str) -> Message:
        """Envoie un message signé et chiffré"""
        if not self.authenticated:
            raise ValueError("Canal non authentifié")
        
        # Chiffrer
        ciphertext, tag = self.encrypt(plaintext)
        timestamp = time.time()
        
        # Construire le message clair pour signature
        msg_for_sig = f"{self.name}|{receiver}|{self.sequence_send}|{timestamp}".encode()
        
        # Signer
        signature = RSAKeyManager.sign(msg_for_sig + ciphertext + tag, self.rsa_private)
        
        return Message(
            sender=self.name,
            receiver=receiver,
            sequence=self.sequence_send - 1,  # sequence_send déjà incrémenté
            timestamp=timestamp,
            ciphertext=ciphertext,
            tag=tag,
            signature=signature
        )
    
    def receive_message(self, message: Message) -> Tuple[bool, str]:
        """Reçoit et vérifie un message"""
        if not self.authenticated:
            return False, "Canal non authentifié"
        
        # Vérifier la destination
        if message.receiver != self.name:
            return False, f"Message destiné à {message.receiver}, pas à {self.name}"
        
        # Vérifier la signature
        msg_for_sig = f"{message.sender}|{message.receiver}|{message.sequence}|{message.timestamp}".encode()
        
        if not RSAKeyManager.verify(msg_for_sig + message.ciphertext + message.tag, 
                                     message.signature, self.peer_public_key):
            return False, "Signature invalide"
        
        # Vérifier le timestamp (tolérance 5 minutes)
        if abs(time.time() - message.timestamp) > 300:
            return False, "Timestamp invalide (trop vieux ou futur)"
        
        # Déchiffrer
        try:
            plaintext = self.decrypt(message.ciphertext, message.tag, message.sequence)
            return True, plaintext
        except ValueError as e:
            return False, f"Erreur déchiffrement: {e}"

class HybrideCryptosystem:
    """Système complet gérant plusieurs sessions"""
    
    def __init__(self):
        self.channels: Dict[str, SecureChannel] = {}
        self.logs: List[Dict] = []
    
    def create_channel(self, name: str) -> SecureChannel:
        """Crée un nouveau canal"""
        channel = SecureChannel(name)
        channel.init_rsa()
        channel.init_dh()
        self.channels[name] = channel
        return channel
    
    def establish_session(self, alice: SecureChannel, bob: SecureChannel):
        """Établit une session sécurisée entre deux canaux"""
        # Échange des clés publiques
        alice.set_peer_public_key(bob.get_public_key())
        bob.set_peer_public_key(alice.get_public_key())
        
        # Échange DH
        alice_pub = alice.dh_public
        bob_pub = bob.dh_public
        
        alice.complete_dh(bob_pub)
        bob.complete_dh(alice_pub)
        
        self._log(f"Session établie entre {alice.name} et {bob.name}", "SUCCESS")
    
    def send(self, sender_name: str, receiver_name: str, plaintext: str) -> Optional[Message]:
        """Envoie un message"""
        if sender_name not in self.channels or receiver_name not in self.channels:
            self._log(f"Envoi impossible: canaux inconnus", "ERROR")
            return None
        
        sender = self.channels[sender_name]
        
        try:
            message = sender.send_message(receiver_name, plaintext)
            self._log(f"Message envoyé: {sender_name} -> {receiver_name} | Séq: {message.sequence}", "INFO")
            return message
        except Exception as e:
            self._log(f"Erreur envoi: {e}", "ERROR")
            return None
    
    def receive(self, receiver_name: str, message: Message) -> Tuple[bool, str]:
        """Reçoit un message"""
        if receiver_name not in self.channels:
            return False, "Canal inconnu"
        
        receiver = self.channels[receiver_name]
        success, result = receiver.receive_message(message)
        
        if success:
            self._log(f"Message reçu par {receiver_name} | Séq: {message.sequence}", "SUCCESS")
        else:
            self._log(f"Échec réception par {receiver_name}: {result}", "ALERT")
        
        return success, result
    
    def simulate_active_attack(self, message: Message) -> Message:
        """Simule une attaque active (modification du message)"""
        # Modifier le ciphertext
        corrupted = bytearray(message.ciphertext)
        if len(corrupted) > 0:
            corrupted[0] ^= 0xFF  # Flip bits
        message.ciphertext = bytes(corrupted)
        
        self._log(f"Attaque active simulée: message corrompu", "ATTACK")
        return message
    
    def _log(self, message: str, level: str):
        """Journalisation avec horodatage"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "level": level,
            "message": message
        }
        self.logs.append(entry)
        print(f"[{entry['timestamp'][:19]}] [{level}] {message}")
    
    def generate_log_report(self) -> str:
        """Génère un rapport des logs chiffrés"""
        lines = []
        lines.append("=" * 70)
        lines.append("RAPPORT DE SESSION - CRYPTOSYSTÈME HYBRIDE")
        lines.append("=" * 70)
        
        lines.append(f"\n📋 {len(self.logs)} événements enregistrés:\n")
        
        for entry in self.logs:
            lines.append(f"{entry['timestamp']} | {entry['level']:8} | {entry['message']}")
        
        lines.append("\n🔐 ÉTABLISSEMENT DES SESSIONS")
        for name, channel in self.channels.items():
            status = "✅ Authentifié" if channel.authenticated else "❌ Non authentifié"
            lines.append(f"  • {name}: {status}")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    system = HybrideCryptosystem()
    
    # Création des participants
    print("🔧 Création des canaux...")
    alice = system.create_channel("Alice")
    bob = system.create_channel("Bob")
    
    # Établissement de la session
    print("\n🔐 Établissement de la session sécurisée...")
    system.establish_session(alice, bob)
    
    # Envoi d'un message
    print("\n💬 Envoi d'un message...")
    message = system.send("Alice", "Bob", "Bonjour Bob, voici le rapport confidentiel.")
    
    if message:
        # Réception normale
        print("\n✅ Réception normale...")
        success, result = system.receive("Bob", message)
        print(f"Résultat: {'Succès' if success else 'Échec'} - {result}")
    
    # Test avec attaque active
    print("\n⚠️ Simulation d'attaque active...")
    message2 = system.send("Alice", "Bob", "Message ultra secret!")
    if message2:
        corrupted = system.simulate_active_attack(message2)
        success, result = system.receive("Bob", corrupted)
        print(f"Résultat après attaque: {'Succès' if success else 'Échec'} - {result}")
    
    # Journal
    print("\n" + system.generate_log_report())
    
    # Détection de rejeu
    print("\n🔄 Test anti-rejeu...")
    if message:
        # Réessayer le même message (devrait être rejeté)
        success, result = system.receive("Bob", message)
        print(f"Tentative rejeu: {result}")