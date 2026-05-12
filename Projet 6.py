"""
Projet 6: Système d'intégrité et de non-répudiation par signature numérique RSA
"""

import hashlib
import json
import time
import secrets
from datetime import datetime
from typing import Tuple, Optional, List, Dict
from dataclasses import dataclass, asdict
import sys

# Pour les grands nombres premiers
import random

def is_prime(n: int, k: int = 10) -> bool:
    """Test de primalité de Miller-Rabin"""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    
    # Écrire n-1 = d * 2^s
    s = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        s += 1
    
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for __ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits: int = 512) -> int:
    """Génère un nombre premier de 'bits' bits"""
    while True:
        p = random.getrandbits(bits)
        # Mettre le bit de poids fort à 1
        p |= (1 << bits - 1) | 1
        if is_prime(p):
            return p

def modinv(a: int, m: int) -> int:
    """Inverse modulaire: a^(-1) mod m"""
    # Algorithme d'Euclide étendu
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError("Pas d'inverse modulaire")
    return x % m

def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Algorithme d'Euclide étendu: retourne (gcd, x, y) avec ax + by = gcd"""
    if a == 0:
        return b, 0, 1
    g, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return g, x, y

class RSAKeyPair:
    """Paire de clés RSA"""
    
    def __init__(self, bits: int = 512):
        self.bits = bits
        self.p = None
        self.q = None
        self.n = None
        self.phi = None
        self.e = 65537  # Exposant public standard
        self.d = None
        self._generate()
    
    def _generate(self):
        """Génère les clés RSA"""
        print(f"🔐 Génération de clés RSA {self.bits} bits...")
        
        # Générer p et q
        self.p = generate_prime(self.bits // 2)
        self.q = generate_prime(self.bits // 2)
        
        # Calculer n = p * q
        self.n = self.p * self.q
        
        # Calculer φ(n) = (p-1)(q-1)
        self.phi = (self.p - 1) * (self.q - 1)
        
        # Calculer d = e^(-1) mod φ(n)
        self.d = modinv(self.e, self.phi)
        
        print(f"✅ Clés générées (n: {self.n.bit_length()} bits)")
    
    def get_public_key(self) -> Tuple[int, int]:
        """Retourne la clé publique (n, e)"""
        return (self.n, self.e)
    
    def get_private_key(self) -> Tuple[int, int]:
        """Retourne la clé privée (n, d)"""
        return (self.n, self.d)
    
    def sign(self, message_hash: int) -> int:
        """Signe un haché avec la clé privée: s = m^d mod n"""
        return pow(message_hash, self.d, self.n)
    
    def verify(self, message_hash: int, signature: int) -> bool:
        """Vérifie une signature avec la clé publique: m' = s^e mod n"""
        decrypted_hash = pow(signature, self.e, self.n)
        return decrypted_hash == message_hash


@dataclass
class AuditEntry:
    """Entrée du journal d'audit"""
    id: int
    user: str
    timestamp: str
    document_hash: str
    signature: int
    document_metadata: str
    
    def to_line(self) -> str:
        """Convertit en ligne pour stockage"""
        return json.dumps(asdict(self))

class SignatureSystem:
    """Système complet de signature numérique avec journal d'audit"""
    
    def __init__(self, user: str, rsa_bits: int = 512):
        self.user = user
        self.rsa = RSAKeyPair(rsa_bits)
        self.audit_log: List[AuditEntry] = []
        self.next_id = 1
    
    def hash_document(self, document: str) -> int:
        """Calcule le SHA-256 du document et retourne l'entier correspondant"""
        hash_bytes = hashlib.sha256(document.encode()).digest()
        # Convertir en entier pour la signature RSA
        return int.from_bytes(hash_bytes, 'big')
    
    def sign_document(self, document: str, metadata: str = "") -> Tuple[int, str]:
        """Signe un document et retourne (signature, hash_hex)"""
        # 1. Calcul du haché
        doc_hash = self.hash_document(document)
        hash_hex = hex(doc_hash)[2:]
        
        # 2. Signature
        signature = self.rsa.sign(doc_hash)
        
        # 3. Journalisation
        entry = AuditEntry(
            id=self.next_id,
            user=self.user,
            timestamp=datetime.now().isoformat(),
            document_hash=hash_hex,
            signature=signature,
            document_metadata=metadata
        )
        self.audit_log.append(entry)
        self.next_id += 1
        
        print(f"📝 Document signé par {self.user} (ID: {entry.id})")
        
        return signature, hash_hex
    
    def verify_signature(self, document: str, signature: int, 
                         expected_hash: str = None) -> Tuple[bool, str]:
        """Vérifie la validité d'une signature"""
        # Calcul du haché du document
        doc_hash = self.hash_document(document)
        hash_hex = hex(doc_hash)[2:]
        
        # Vérification du haché si fourni
        if expected_hash and hash_hex != expected_hash:
            return False, f"Haché mismatch: attendu {expected_hash[:16]}..., obtenu {hash_hex[:16]}..."
        
        # Vérification cryptographique
        is_valid = self.rsa.verify(doc_hash, signature)
        
        if is_valid:
            return True, "Signature valide - Document authentique et non répudiable"
        else:
            return False, "Signature invalide - Document altéré ou clé incorrecte"
    
    def verify_audit_integrity(self) -> Dict:
        """Vérifie l'intégrité globale du journal d'audit"""
        results = {
            "total_entries": len(self.audit_log),
            "valid_entries": 0,
            "corrupted_entries": [],
            "is_consistent": True,
            "tampering_detected": False
        }
        
        for i, entry in enumerate(self.audit_log):
            # Vérifier que la signature correspond bien au document haché
            # Pour la vérification, on reconstitue le haché à partir de l'entrée
            try:
                # Simuler la vérification de l'intégrité de l'entrée
                entry_hash = int(entry.document_hash, 16)
                is_valid = self.rsa.verify(entry_hash, entry.signature)
                
                if is_valid:
                    results["valid_entries"] += 1
                else:
                    results["corrupted_entries"].append({
                        "entry_id": entry.id,
                        "user": entry.user,
                        "reason": "Signature invalide"
                    })
            except Exception as e:
                results["corrupted_entries"].append({
                    "entry_id": entry.id,
                    "user": entry.user,
                    "reason": str(e)
                })
        
        results["is_consistent"] = len(results["corrupted_entries"]) == 0
        results["tampering_detected"] = not results["is_consistent"]
        
        return results
    
    def simulate_tampering(self, entry_id: int, new_content: str) -> bool:
        """Simule une modification manuelle du journal"""
        for entry in self.audit_log:
            if entry.id == entry_id:
                # Modifier le document_hash
                old_hash = entry.document_hash
                # Simuler une altération
                entry.document_hash = hashlib.sha256(new_content.encode()).hexdigest()
                print(f"⚠️ TAMPERING SIMULÉ: Entrée #{entry_id} modifiée!")
                print(f"   Ancien haché: {old_hash[:32]}...")
                print(f"   Nouveau haché: {entry.document_hash[:32]}...")
                return True
        return False
    
    def export_audit_log(self) -> str:
        """Exporte le journal d'audit en JSON"""
        return json.dumps([asdict(e) for e in self.audit_log], indent=2)
    
    def generate_report(self) -> str:
        """Génère un rapport complet du système"""
        lines = []
        lines.append("=" * 70)
        lines.append("RAPPORT DU SYSTÈME DE SIGNATURE NUMÉRIQUE RSA")
        lines.append("=" * 70)
        
        lines.append(f"\n🔑 PARAMÈTRES RSA")
        lines.append(f"  Utilisateur: {self.user}")
        lines.append(f"  Modules (n) taille: {self.rsa.n.bit_length()} bits")
        lines.append(f"  Exposant public (e): {self.rsa.e}")
        lines.append(f"  Exposant privé (d): {self.rsa.d.bit_length()} bits")
        
        lines.append(f"\n📋 JOURNAL D'AUDIT")
        lines.append(f"  Nombre d'entrées: {len(self.audit_log)}")
        
        integrity = self.verify_audit_integrity()
        lines.append(f"  Intégrité: {'✅ Validé' if integrity['is_consistent'] else '❌ Corrompu'}")
        lines.append(f"  Entrées valides: {integrity['valid_entries']}/{integrity['total_entries']}")
        
        if integrity['corrupted_entries']:
            lines.append(f"\n⚠️ ENTREES CORROMPUES DÉTECTÉES:")
            for ce in integrity['corrupted_entries']:
                lines.append(f"    - ID #{ce['entry_id']} ({ce['user']}): {ce['reason']}")
        
        lines.append(f"\n📊 PROPRIÉTÉS DE SÉCURITÉ")
        lines.append(f"  • Intégrité: Le haché SHA-256 garantit qu'aucune modification n'est passée inaperçue")
        lines.append(f"  • Authenticité: La signature RSA avec clé privée prouve l'origine")
        lines.append(f"  • Non-répudiation: Seul le détenteur de la clé privée a pu signer")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    print("=" * 70)
    print("SYSTÈME D'INTÉGRITÉ ET DE NON-RÉPUDIATION PAR SIGNATURE RSA")
    print("=" * 70)
    
    # 1. Création du système pour Alice
    print("\n🔧 Initialisation...\n")
    system = SignatureSystem("Alice", rsa_bits=512)
    
    # 2. Signature de documents
    print("\n📝 SIGNATURE DE DOCUMENTS\n")
    
    doc1 = "Contrat de vente: Alice vend sa voiture à Bob pour 10000€"
    sig1, hash1 = system.sign_document(doc1, metadata="contrat_vente_voiture")
    print(f"   Document: '{doc1[:50]}...'")
    print(f"   Signature: {sig1}")
    print(f"   SHA-256: {hash1[:32]}...")
    
    doc2 = "Autorisation de débit: Paiement de 10000€ autorisé"
    sig2, hash2 = system.sign_document(doc2, metadata="autorisation_paiement")
    print(f"\n   Document: '{doc2[:50]}...'")
    print(f"   Signature: {sig2}")
    
    # 3. Vérification des signatures
    print("\n🔍 VÉRIFICATION DES SIGNATURES\n")
    
    valid, msg = system.verify_signature(doc1, sig1, hash1)
    print(f"Document 1: {msg}")
    
    # Simuler une altération du document
    doc1_altered = doc1.replace("10000€", "50000€")
    valid, msg = system.verify_signature(doc1_altered, sig1, hash1)
    print(f"Document 1 (altéré): {msg}")
    
    # 4. Vérification d'intégrité du journal
    print("\n📊 VÉRIFICATION INTÉGRITÉ DU JOURNAL\n")
    integrity = system.verify_audit_integrity()
    print(f"Intégrité du journal: {'OK' if integrity['is_consistent'] else 'PROBLÈME DÉTECTÉ'}")
    
    # 5. Simulation de falsification du journal
    print("\n⚠️ SIMULATION DE FALSIFICATION DU JOURNAL\n")
    system.simulate_tampering(1, "Faux contrat: Alice vend à Malory pour 1€")
    
    # 6. Nouvelle vérification - la falsification doit être détectée
    print("\n🔍 VÉRIFICATION APRÈS FALSIFICATION\n")
    integrity = system.verify_audit_integrity()
    print(f"Intégrité du journal: {'OK' if integrity['is_consistent'] else '❌ ALTÉRATION DÉTECTÉE'}")
    
    if integrity['corrupted_entries']:
        print(f"Entrée corrompue détectée: ID #{integrity['corrupted_entries'][0]['entry_id']}")
    
    # 7. Rapport final
    print("\n" + system.generate_report())
    
    # 8. Export du journal
    print("\n📁 EXPORT DU JOURNAL D'AUDIT")
    print(system.export_audit_log()[:500] + "...")