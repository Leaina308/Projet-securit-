#!/usr/bin/env python3
"""
Projet 11: Simulateur biométrique avec FAR, FRR, EER et fusion multimodale
Version sans dépendances externes (stdlib uniquement)
"""

import random
import math
from typing import Tuple, List, Dict
from dataclasses import dataclass

@dataclass
class BiomodalResult:
    far: float  # False Acceptance Rate
    frr: float  # False Rejection Rate
    threshold: float
    eer: float  # Equal Error Rate

class BiometricSensor:
    def __init__(self, name: str, mu_genuine: float, sigma_genuine: float,
                 mu_impostor: float, sigma_impostor: float):
        self.name = name
        self.mu_g = mu_genuine
        self.sigma_g = sigma_genuine
        self.mu_i = mu_impostor
        self.sigma_i = sigma_impostor
    
    @staticmethod
    def normal_distribution(mu: float, sigma: float) -> float:
        """Génère une valeur selon une distribution normale (Box-Muller)"""
        u1 = random.random()
        u2 = random.random()
        z0 = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        return mu + sigma * z0
    
    def score_genuine(self) -> float:
        """Génère un score pour un utilisateur légitime"""
        return self.normal_distribution(self.mu_g, self.sigma_g)
    
    def score_impostor(self) -> float:
        """Génère un score pour un imposteur"""
        return self.normal_distribution(self.mu_i, self.sigma_i)
    
    def calculate_far_frr(self, threshold: float, n_samples: int = 10000) -> Tuple[float, float]:
        """Calcule FAR et FRR pour un seuil donné"""
        impostor_scores = [self.score_impostor() for _ in range(n_samples)]
        genuine_scores = [self.score_genuine() for _ in range(n_samples)]
        
        far = sum(1 for s in impostor_scores if s >= threshold) / n_samples
        frr = sum(1 for s in genuine_scores if s < threshold) / n_samples
        
        return far, frr
    
    def find_eer(self, thresholds: List[float]) -> BiomodalResult:
        """Trouve l'Equal Error Rate"""
        best_eer = float('inf')
        best_threshold = 0
        best_far = best_frr = 0
        
        for threshold in thresholds:
            far, frr = self.calculate_far_frr(threshold)
            eer = abs(far - frr)
            
            if eer < best_eer:
                best_eer = eer
                best_threshold = threshold
                best_far = far
                best_frr = frr
        
        return BiomodalResult(
            far=best_far,
            frr=best_frr,
            threshold=best_threshold,
            eer=(best_far + best_frr) / 2
        )

class MultimodalBiometricSystem:
    def __init__(self, sensor1: BiometricSensor, sensor2: BiometricSensor):
        self.sensor1 = sensor1
        self.sensor2 = sensor2
    
    def fusion_and(self, score1: float, score2: float, threshold1: float, threshold2: float) -> bool:
        """Fusion AND: les deux doivent dépasser leur seuil"""
        return score1 >= threshold1 and score2 >= threshold2
    
    def fusion_or(self, score1: float, score2: float, threshold1: float, threshold2: float) -> bool:
        """Fusion OR: un seul doit dépasser son seuil"""
        return score1 >= threshold1 or score2 >= threshold2
    
    def fusion_score_level(self, score1: float, score2: float, weights: Tuple[float, float] = (0.5, 0.5)) -> float:
        """Fusion niveau score: moyenne pondérée"""
        return weights[0] * score1 + weights[1] * score2
    
    def calculate_multimodal_far_frr(self, thresholds: Tuple[float, float], 
                                      n_samples: int = 10000, fusion_type: str = "and") -> Tuple[float, float]:
        """Calcule FAR/FRR pour le système multimodal"""
        acceptances_impostor = 0
        rejections_genuine = 0
        
        for _ in range(n_samples):
            score1_i = self.sensor1.score_impostor()
            score2_i = self.sensor2.score_impostor()
            score1_g = self.sensor1.score_genuine()
            score2_g = self.sensor2.score_genuine()
            
            if fusion_type == "and":
                accept_impostor = self.fusion_and(score1_i, score2_i, thresholds[0], thresholds[1])
                accept_genuine = self.fusion_and(score1_g, score2_g, thresholds[0], thresholds[1])
            elif fusion_type == "or":
                accept_impostor = self.fusion_or(score1_i, score2_i, thresholds[0], thresholds[1])
                accept_genuine = self.fusion_or(score1_g, score2_g, thresholds[0], thresholds[1])
            elif fusion_type == "score":
                combined_i = self.fusion_score_level(score1_i, score2_i)
                combined_g = self.fusion_score_level(score1_g, score2_g)
                mean_threshold = (thresholds[0] + thresholds[1]) / 2
                accept_impostor = combined_i >= mean_threshold
                accept_genuine = combined_g >= mean_threshold
            else:
                raise ValueError("Type de fusion inconnu")
            
            if accept_impostor:
                acceptances_impostor += 1
            if not accept_genuine:
                rejections_genuine += 1
        
        far = acceptances_impostor / n_samples
        frr = rejections_genuine / n_samples
        
        return far, frr
    
    def find_optimal_threshold(self, thresholds1: List[float], thresholds2: List[float],
                                fusion_type: str = "and") -> Tuple[float, float, float]:
        """Trouve le seuil optimal minimisant l'erreur totale"""
        best_error = float('inf')
        best_t1 = best_t2 = 0
        best_far = best_frr = 0
        
        for t1 in thresholds1:
            for t2 in thresholds2:
                far, frr = self.calculate_multimodal_far_frr((t1, t2), fusion_type=fusion_type)
                total_error = far + frr
                
                if total_error < best_error:
                    best_error = total_error
                    best_t1, best_t2 = t1, t2
                    best_far, best_frr = far, frr
        
        return best_t1, best_t2, (best_far + best_frr) / 2
    
    def generate_roc_curve(self, n_points: int = 20) -> Dict:
        """Génère des points pour la courbe ROC"""
        thresholds = [20 + (60 / (n_points - 1)) * i for i in range(n_points)]
        points = []
        
        for thresh in thresholds:
            far, frr = self.calculate_multimodal_far_frr((thresh, thresh), fusion_type="score")
            points.append({
                "threshold": thresh,
                "far": far,
                "frr": frr,
                "tpr": 1 - frr,  # True Positive Rate
                "fpr": far        # False Positive Rate
            })
        
        return {"points": points, "thresholds": thresholds}

class BiometricSimulator:
    def __init__(self):
        self.fingerprint = BiometricSensor("Empreinte digitale", mu_genuine=80, sigma_genuine=10,
                                           mu_impostor=40, sigma_impostor=15)
        self.voice = BiometricSensor("Reconnaissance vocale", mu_genuine=75, sigma_genuine=12,
                                     mu_impostor=45, sigma_impostor=14)
        self.multimodal = MultimodalBiometricSystem(self.fingerprint, self.voice)
    
    def analyze_single_modal(self, sensor: BiometricSensor) -> BiomodalResult:
        """Analyse pour une modalité seule"""
        thresholds = [30 + (60 / 49) * i for i in range(50)]
        return sensor.find_eer(thresholds)
    
    def analyze_multimodal(self) -> Dict:
        """Analyse pour le système multimodal"""
        thresholds = [30 + (60 / 29) * i for i in range(30)]
        
        # Différentes fusions
        and_result = self.multimodal.find_optimal_threshold(thresholds, thresholds, "and")
        or_result = self.multimodal.find_optimal_threshold(thresholds, thresholds, "or")
        score_result = self.multimodal.find_optimal_threshold(thresholds, thresholds, "score")
        
        roc_data = self.multimodal.generate_roc_curve()
        
        return {
            "fusion_and": {"threshold1": and_result[0], "threshold2": and_result[1], "eer": and_result[2]},
            "fusion_or": {"threshold1": or_result[0], "threshold2": or_result[1], "eer": or_result[2]},
            "fusion_score": {"threshold1": score_result[0], "threshold2": score_result[1], "eer": score_result[2]},
            "roc_points": roc_data["points"]
        }
    
    def display_ascii_roc(self, points: List[Dict]):
        """Affiche une courbe ROC en ASCII"""
        print("\n📈 COURBE ROC (ASCII)")
        print("  1.0 ┌" + "─" * 50 + "┐")
        
        for y in range(10, -1, -1):
            line = f"{y/10:.1f} │"
            tpr_target = y / 10
            
            for x in range(0, 11):
                fpr_target = x / 10
                # Trouver le point le plus proche
                closest = min(points, key=lambda p: abs(p['tpr'] - tpr_target) + abs(p['fpr'] - fpr_target))
                if abs(closest['tpr'] - tpr_target) < 0.05 and abs(closest['fpr'] - fpr_target) < 0.05:
                    line += "●"
                else:
                    line += " "
            
            print(line)
        
        print("      └" + "─" * 8 + "┴" + "─" * 8 + "┴" + "─" * 8 + "┴" + "─" * 8 + "┴" + "─" * 8 + "┘")
        print("      0.0   0.2   0.4   0.6   0.8   1.0")
        print("                    FPR")
    
    def generate_report(self) -> str:
        """Génère un rapport complet"""
        report = []
        report.append("=" * 70)
        report.append("SIMULATION BIOMÉTRIQUE - RAPPORT COMPLET")
        report.append("=" * 70)
        
        # Analyse unimodale
        report.append("\n📊 ANALYSE UNIMODALE\n")
        
        fp_result = self.analyze_single_modal(self.fingerprint)
        report.append(f"🔹 Empreinte digitale:")
        report.append(f"   FAR (seuil {fp_result.threshold:.1f}): {fp_result.far:.4f} ({fp_result.far*100:.2f}%)")
        report.append(f"   FRR: {fp_result.frr:.4f} ({fp_result.frr*100:.2f}%)")
        report.append(f"   EER: {fp_result.eer:.4f} ({fp_result.eer*100:.2f}%)")
        
        voice_result = self.analyze_single_modal(self.voice)
        report.append(f"\n🔹 Reconnaissance vocale:")
        report.append(f"   FAR (seuil {voice_result.threshold:.1f}): {voice_result.far:.4f} ({voice_result.far*100:.2f}%)")
        report.append(f"   FRR: {voice_result.frr:.4f} ({voice_result.frr*100:.2f}%)")
        report.append(f"   EER: {voice_result.eer:.4f} ({voice_result.eer*100:.2f}%)")
        
        # Analyse multimodale
        report.append("\n\n📊 ANALYSE MULTIMODALE\n")
        mm_result = self.analyze_multimodal()
        
        report.append("🔹 Fusion AND:")
        report.append(f"   EER: {mm_result['fusion_and']['eer']:.4f} ({mm_result['fusion_and']['eer']*100:.2f}%)")
        
        report.append("\n🔹 Fusion OR:")
        report.append(f"   EER: {mm_result['fusion_or']['eer']:.4f} ({mm_result['fusion_or']['eer']*100:.2f}%)")
        
        report.append("\n🔹 Fusion niveau score:")
        report.append(f"   EER: {mm_result['fusion_score']['eer']:.4f} ({mm_result['fusion_score']['eer']*100:.2f}%)")
        
        # Justification mathématique
        report.append("\n\n📖 JUSTIFICATION MATHÉMATIQUE")
        report.append("=" * 50)
        report.append("Pourquoi la multimodalité réduit FAR et FRR simultanément ?\n")
        report.append("Soit deux capteurs indépendants avec FAR₁, FRR₁ et FAR₂, FRR₂.")
        report.append("\nFusion AND:")
        report.append("  FAR_and = FAR₁ × FAR₂  (diminution drastique)")
        report.append("  FRR_and = 1 - (1-FRR₁)(1-FRR₂) ≈ FRR₁ + FRR₂ (augmentation)")
        report.append("\nFusion OR:")
        report.append("  FAR_or = 1 - (1-FAR₁)(1-FAR₂) ≈ FAR₁ + FAR₂ (augmentation)")
        report.append("  FRR_or = FRR₁ × FRR₂ (diminution drastique)")
        report.append("\n→ En fusionnant au niveau des scores, on obtient le meilleur compromis:")
        report.append("  La distribution des scores combinés a une meilleure séparation entre")
        report.append("  légitimes et imposteurs, permettant de réduire simultanément FAR et FRR.")
        
        return '\n'.join(report)


# Exemple d'utilisation
if __name__ == "__main__":
    simulator = BiometricSimulator()
    
    print(simulator.generate_report())
    
    # Afficher la courbe ROC
    mm_result = simulator.analyze_multimodal()
    simulator.display_ascii_roc(mm_result["roc_points"])
