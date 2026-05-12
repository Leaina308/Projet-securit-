#!/usr/bin/env python3
"""
Projet 12: Système complet de gestion des risques et analyse quantitative
"""

from enum import Enum
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass, field
from datetime import datetime

class RiskLevel(Enum):
    CRITICAL = "CRITIQUE"
    HIGH = "ÉLEVÉ"
    MEDIUM = "MOYEN"
    LOW = "FAIBLE"

@dataclass
class Asset:
    name: str
    value: float  # Valeur en euros
    description: str

@dataclass
class Threat:
    name: str
    probability: float  # 0 à 1
    description: str

@dataclass
class Vulnerability:
    name: str
    severity: float  # 1 à 10
    description: str

@dataclass
class Countermeasure:
    name: str
    effectiveness: float  # 1 à 10
    cost: float  # En euros
    description: str

@dataclass
class RiskScenario:
    asset: Asset
    threat: Threat
    vulnerability: Vulnerability
    countermeasures: List[Countermeasure] = field(default_factory=list)
    
    def calculate_initial_risk(self) -> float:
        """Risque initial sans contre-mesure: R = M × V"""
        return self.threat.probability * self.vulnerability.severity
    
    def calculate_residual_risk(self) -> float:
        """Risque résiduel avec contre-mesures"""
        if not self.countermeasures:
            return self.calculate_initial_risk()
        
        # Efficacité combinée des contre-mesures
        combined_effectiveness = sum(cm.effectiveness for cm in self.countermeasures)
        max_effectiveness = 10  # Efficacité maximale
        effectiveness_factor = min(combined_effectiveness / max_effectiveness, 0.95)
        
        return self.calculate_initial_risk() * (1 - effectiveness_factor)
    
    def get_risk_level(self, risk_value: float) -> RiskLevel:
        if risk_value >= 7:
            return RiskLevel.CRITICAL
        elif risk_value >= 4:
            return RiskLevel.HIGH
        elif risk_value >= 2:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW

class RiskManagementSystem:
    def __init__(self):
        self.scenarios: List[RiskScenario] = []
        self._init_default_scenarios()
    
    def _init_default_scenarios(self):
        """Initialise 10 scénarios pré-remplis"""
        scenarios_data = [
            # 1. Virus / Malware
            {
                "asset": Asset("Serveur de fichiers", 50000, "Stockage des documents critiques"),
                "threat": Threat("Virus/Malware", 0.7, "Infection par logiciel malveillant"),
                "vulnerability": Vulnerability("Antivirus obsolète", 8, "Signature non à jour"),
                "countermeasures": [
                    Countermeasure("Antivirus nouvelle génération", 8, 5000, "Détection comportementale"),
                    Countermeasure("Segmentation réseau", 7, 3000, "Isolement des zones critiques"),
                ]
            },
            # 2. Ingénierie sociale
            {
                "asset": Asset("Base de données clients", 100000, "Données personnelles des clients"),
                "threat": Threat("Ingénierie sociale", 0.6, "Hameçonnage des employés"),
                "vulnerability": Vulnerability("Manque de formation", 9, "Utilisateurs non sensibilisés"),
                "countermeasures": [
                    Countermeasure("Formation sensibilisation", 7, 2000, "Formation annuelle"),
                    Countermeasure("MFA obligatoire", 9, 10000, "Double authentification"),
                ]
            },
            # 3. Panne matérielle
            {
                "asset": Asset("Serveur principal", 30000, "Hébergement des applications métier"),
                "threat": Threat("Panne matérielle", 0.4, "Défaillance disque ou alimentation"),
                "vulnerability": Vulnerability("Pas de redondance", 7, "Un seul point de défaillance"),
                "countermeasures": [
                    Countermeasure("RAID 1", 6, 2000, "Miroir disque"),
                    Countermeasure("Périphériques redondants", 8, 5000, "Alimentation et ventilateurs"),
                ]
            },
            # 4. DDoS
            {
                "asset": Asset("Site e-commerce", 200000, "Génération de revenus"),
                "threat": Threat("Attaque DDoS", 0.5, "Déni de service distribué"),
                "vulnerability": Vulnerability("Bande passante limitée", 8, "Infrastructure non dimensionnée"),
                "countermeasures": [
                    Countermeasure("Protection anti-DDoS", 9, 15000, "Filtrage de trafic"),
                    Countermeasure("CDN", 7, 8000, "Distribution géographique"),
                ]
            },
            # 5. Ransomware
            {
                "asset": Asset("Système de sauvegarde", 80000, "Backups des données critiques"),
                "threat": Threat("Ransomware", 0.5, "Chiffrement des données"),
                "vulnerability": Vulnerability("Backups accessibles", 9, "Backups montés en écriture"),
                "countermeasures": [
                    Countermeasure("Backups immuables", 9, 12000, "Stockage WORM"),
                    Countermeasure("Air gap", 10, 25000, "Isolation physique des backups"),
                ]
            },
            # 6. Perte de données
            {
                "asset": Asset("Données RH", 50000, "Informations employés"),
                "threat": Threat("Erreur humaine", 0.6, "Suppression accidentelle"),
                "vulnerability": Vulnerability("Droits trop larges", 6, "Accès excessifs"),
                "countermeasures": [
                    Countermeasure("Quotadisc", 5, 0, "Limites de suppression"),
                    Countermeasure("Corbeille réseau", 6, 1000, "Restauration facile"),
                ]
            },
            # 7. Intrusion externe
            {
                "asset": Asset("Pare-feu", 20000, "Protection périmétrique"),
                "threat": Threat("Intrusion externe", 0.4, "Piratage du réseau"),
                "vulnerability": Vulnerability("Configuration par défaut", 8, "Règles non durcies"),
                "countermeasures": [
                    Countermeasure("Audit configuration", 8, 5000, "Revue trimestrielle"),
                    Countermeasure("IDS/IPS", 7, 12000, "Détection d'intrusion"),
                ]
            },
            # 8. Vol de session
            {
                "asset": Asset("Accès distant", 40000, "VPN et télétravail"),
                "threat": Threat("Vol de session", 0.3, "Cookie hijacking"),
                "vulnerability": Vulnerability("HTTP non chiffré", 9, "Trafic en clair"),
                "countermeasures": [
                    Countermeasure("TLS 1.3", 9, 0, "Chiffrement bout-en-bout"),
                    Countermeasure("Session timeout", 7, 0, "Expiration rapide"),
                ]
            },
            # 9. Fuite d'information
            {
                "asset": Asset("Boîte mail", 30000, "Échanges confidentiels"),
                "threat": Threat("Fuite d'information", 0.5, "Transfert non autorisé"),
                "vulnerability": Vulnerability("DLP absent", 8, "Pas de contrôle"),
                "countermeasures": [
                    Countermeasure("DLP", 8, 20000, "Prévention perte données"),
                    Countermeasure("Classification des données", 6, 8000, "Marquage des docs"),
                ]
            },
            # 10. Déni de service interne
            {
                "asset": Asset("Imprimantes réseau", 10000, "Infrastructure impression"),
                "threat": Threat("Déni de service interne", 0.3, "Flooding local"),
                "vulnerability": Vulnerability("NAT mal configuré", 5, "Ports ouverts"),
                "countermeasures": [
                    Countermeasure("ACL", 7, 0, "Filtrage par IP"),
                    Countermeasure("Rate limiting", 6, 0, "Limite de paquets"),
                ]
            },
        ]
        
        for data in scenarios_data:
            scenario = RiskScenario(
                asset=data["asset"],
                threat=data["threat"],
                vulnerability=data["vulnerability"],
                countermeasures=data["countermeasures"]
            )
            self.scenarios.append(scenario)
    
    def add_custom_scenario(self, asset: Asset, threat: Threat, 
                            vulnerability: Vulnerability, 
                            countermeasures: List[Countermeasure] = None):
        """Ajoute un scénario personnalisé"""
        scenario = RiskScenario(asset, threat, vulnerability, countermeasures or [])
        self.scenarios.append(scenario)
    
    def calculate_risk_for_scenario(self, scenario: RiskScenario) -> Dict:
        """Calcule tous les indicateurs de risque pour un scénario"""
        initial_risk = scenario.calculate_initial_risk()
        residual_risk = scenario.calculate_residual_risk()
        
        return {
            "asset": scenario.asset.name,
            "threat": scenario.threat.name,
            "initial_risk": initial_risk,
            "residual_risk": residual_risk,
            "initial_level": scenario.get_risk_level(initial_risk),
            "residual_level": scenario.get_risk_level(residual_risk),
            "risk_reduction": initial_risk - residual_risk,
            "reduction_percentage": ((initial_risk - residual_risk) / initial_risk) * 100 if initial_risk > 0 else 0
        }
    
    def calculate_roi(self, scenario: RiskScenario, asset_value: float) -> float:
        """Calcule le ROI d'un investissement"""
        initial_risk = scenario.calculate_initial_risk()
        residual_risk = scenario.calculate_residual_risk()
        
        # Réduction du risque en valeur monétaire
        risk_exposure_reduction = (initial_risk - residual_risk) * asset_value
        
        # Coût total des contre-mesures
        total_cost = sum(cm.cost for cm in scenario.countermeasures)
        
        if total_cost == 0:
            return float('inf')
        
        roi = (risk_exposure_reduction - total_cost) / total_cost * 100
        return roi
    
    def prioritize_risks(self) -> List[Dict]:
        """Priorise les risques par niveau"""
        results = []
        for scenario in self.scenarios:
            risk_data = self.calculate_risk_for_scenario(scenario)
            results.append(risk_data)
        
        # Trier par risque résiduel décroissant
        results.sort(key=lambda x: x["residual_risk"], reverse=True)
        return results
    
    def simulate_investment(self, scenario_index: int, new_countermeasures: List[Countermeasure]) -> Dict:
        """Simule l'impact d'un investissement en sécurité"""
        if scenario_index >= len(self.scenarios):
            return {"error": "Scénario invalide"}
        
        original = self.scenarios[scenario_index]
        original_risk = original.calculate_residual_risk()
        
        # Sauvegarde des contre-mesures originales
        old_cm = original.countermeasures.copy()
        
        # Appliquer les nouvelles contre-mesures
        original.countermeasures = new_countermeasures
        new_risk = original.calculate_residual_risk()
        
        # Restaurer
        original.countermeasures = old_cm
        
        return {
            "scenario": original.asset.name,
            "original_risk": original_risk,
            "new_risk": new_risk,
            "reduction": original_risk - new_risk,
            "investment_cost": sum(cm.cost for cm in new_countermeasures),
            "roi": self.calculate_roi(original, original.asset.value) if new_risk < original_risk else 0
        }
    
    def generate_action_plan(self) -> str:
        """Génère un plan d'action recommandé"""
        lines = []
        lines.append("=" * 70)
        lines.append("PLAN D'ACTION RECOMMANDÉ - GESTION DES RISQUES")
        lines.append("=" * 70)
        
        prioritized = self.prioritize_risks()
        
        # Actions par niveau
        lines.append("\n🎯 ACTIONS PRIORITAIRES (Risques CRITIQUES et ÉLEVÉS)\n")
        
        for risk in prioritized:
            if risk["residual_level"] in (RiskLevel.CRITICAL, RiskLevel.HIGH):
                lines.append(f"📌 {risk['asset']} - Niveau {risk['residual_level'].value}")
                lines.append(f"   Risque actuel: {risk['residual_risk']:.2f} (vs initial {risk['initial_risk']:.2f})")
                lines.append(f"   Réduction: {risk['reduction_percentage']:.1f}%")
                
                # Recommandation
                if risk['residual_risk'] > 7:
                    lines.append("   → Action immédiate requise: investissement nécessaire")
                elif risk['residual_risk'] > 4:
                    lines.append("   → Planifier correction dans les 30 jours")
                lines.append("")
        
        lines.append("\n💰 RECOMMANDATIONS D'INVESTISSEMENT\n")
        
        # Calculer les ROI pour chaque scénario critique
        invest_scenarios = []
        for i, scenario in enumerate(self.scenarios):
            if scenario.calculate_residual_risk() > 4:
                roi = self.calculate_roi(scenario, scenario.asset.value)
                invest_scenarios.append((scenario.asset.name, roi, scenario.calculate_residual_risk()))
        
        invest_scenarios.sort(key=lambda x: x[1], reverse=True)
        
        for asset, roi, risk in invest_scenarios[:5]:
            lines.append(f"• {asset}: ROI = {roi:.1f}% | Risque résiduel = {risk:.2f}")
        
        lines.append("\n✅ MEILLEURES PRATIQUES À IMPLÉMENTER\n")
        lines.append("1. Authentification multi-facteurs pour tous les accès critiques")
        lines.append("2. Sauvegardes immuables hors site")
        lines.append("3. Segmentation réseau et privilèges minimum")
        lines.append("4. Formation continue des utilisateurs")
        lines.append("5. Audit de sécurité trimestriel")
        
        return '\n'.join(lines)
    
    def generate_full_report(self) -> str:
        """Génère un rapport complet de tous les risques"""
        lines = []
        lines.append("=" * 80)
        lines.append("RAPPORT DE GESTION DES RISQUES - ANALYSE QUANTITATIVE")
        lines.append(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 80)
        
        prioritized = self.prioritize_risks()
        
        lines.append("\n📊 TABLEAU DES RISQUES\n")
        lines.append(f"{'Actif':<25} {'Risque initial':<15} {'Risque résiduel':<15} {'Niveau':<10} {'Réduction':<10}")
        lines.append("-" * 80)
        
        for risk in prioritized:
            lines.append(f"{risk['asset']:<25} {risk['initial_risk']:<15.2f} {risk['residual_risk']:<15.2f} "
                        f"{risk['residual_level'].value:<10} {risk['reduction_percentage']:<10.1f}%")
        
        lines.append(f"\n📈 STATISTIQUES GLOBALES")
        
        avg_initial = sum(r['initial_risk'] for r in prioritized) / len(prioritized)
        avg_residual = sum(r['residual_risk'] for r in prioritized) / len(prioritized)
        total_reduction = avg_initial - avg_residual
        
        lines.append(f"Risque moyen initial: {avg_initial:.2f}")
        lines.append(f"Risque moyen résiduel: {avg_residual:.2f}")
        lines.append(f"Réduction moyenne: {total_reduction:.2f} ({total_reduction/avg_initial*100:.1f}%)")
        
        # Nombre par niveau
        levels = {level: 0 for level in RiskLevel}
        for risk in prioritized:
            levels[risk['residual_level']] += 1
        
        lines.append(f"\n📊 RÉPARTITION DES RISQUES")
        for level, count in levels.items():
            lines.append(f"{level.value}: {count} scénario(s)")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    rms = RiskManagementSystem()
    
    print(rms.generate_full_report())
    
    print("\n" + rms.generate_action_plan())
    
    # Simuler un investissement
    print("\n🔍 SIMULATION D'INVESTISSEMENT\n")
    
    new_cm = [
        Countermeasure("Solution DLP avancée", 9, 30000, "Détection IA"),
        Countermeasure("Chiffrement des emails", 8, 15000, "PGP intégré"),
    ]
    
    simulation = rms.simulate_investment(0, new_cm)  # Scénario "Serveur de fichiers"
    print(f"Scénario: {simulation['scenario']}")
    print(f"Risque original: {simulation['original_risk']:.2f}")
    print(f"Nouveau risque: {simulation['new_risk']:.2f}")
    print(f"Réduction: {simulation['reduction']:.2f}")
    print(f"Investissement: {simulation['investment_cost']:.0f} €")
    print(f"ROI: {simulation['roi']:.1f}%")